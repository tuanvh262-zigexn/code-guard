//! Gọi git CLI: tìm gốc repo, file đã đổi (kể cả đổi tên), nội dung ở HEAD / index.
//!
//! Lệnh git lỗi luôn là lỗi: guard không được báo "0 vi phạm" khi thực ra không kiểm được gì.

use anyhow::{Context, Result, bail};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn git(root: &Path, args: &[&str]) -> Result<Output> {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .context("không chạy được `git` (chưa cài?)")
}

/// Chạy git, trả stdout; mã thoát khác 0 là lỗi kèm stderr.
fn git_ok(root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = git(root, args)?;
    if !out.status.success() {
        bail!(
            "`git {}` lỗi ở {}: {}",
            args.join(" "),
            root.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

/// Gốc repo chứa `dir`; `Ok(None)` khi `dir` không nằm trong repo git nào.
/// Lỗi khác (ví dụ git từ chối repo vì "dubious ownership") là lỗi, không bị coi là "không phải repo".
pub fn toplevel(dir: &Path) -> Result<Option<PathBuf>> {
    let out = git(dir, &["rev-parse", "--show-toplevel"])?;
    if out.status.success() {
        return Ok(Some(PathBuf::from(
            String::from_utf8_lossy(&out.stdout).trim(),
        )));
    }
    let err = String::from_utf8_lossy(&out.stderr);
    if err.contains("not a git repository") {
        return Ok(None);
    }
    bail!("git lỗi ở {}: {}", dir.display(), err.trim())
}

fn has_head(root: &Path) -> Result<bool> {
    let out = git(root, &["rev-parse", "--verify", "-q", "HEAD"])?;
    // `-q`: HEAD chưa có (repo chưa commit) thì thoát 1 và không in gì.
    if out.status.success() {
        return Ok(true);
    }
    if out.status.code() == Some(1) && out.stderr.is_empty() {
        return Ok(false);
    }
    bail!(
        "git rev-parse HEAD lỗi: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    )
}

/// Một file thay đổi so với HEAD.
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub path: String,
    /// Đường dẫn ở HEAD để so sánh: bằng `path` khi sửa, tên cũ khi đổi tên, `None` khi file mới.
    pub base: Option<String>,
    pub deleted: bool,
}

fn split_z(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

/// Đọc `--name-status -z`: `M\0path\0`, `R100\0old\0new\0`, `D\0path\0`...
fn parse_name_status(bytes: &[u8]) -> Result<Vec<Change>> {
    let parts = split_z(bytes);
    let mut out = Vec::new();
    let mut it = parts.into_iter();
    while let Some(status) = it.next() {
        let path = it.next().context("git --name-status thiếu đường dẫn")?;
        match status.chars().next() {
            Some('R') => {
                let new = it.next().context("git --name-status thiếu tên mới")?;
                out.push(Change {
                    path: new,
                    base: Some(path),
                    deleted: false,
                });
            }
            Some('A') => out.push(Change {
                path,
                base: None,
                deleted: false,
            }),
            Some('D') => out.push(Change {
                base: Some(path.clone()),
                path,
                deleted: true,
            }),
            Some('M' | 'T') => out.push(Change {
                base: Some(path.clone()),
                path,
                deleted: false,
            }),
            _ => bail!("git --name-status: trạng thái lạ `{status}`"),
        }
    }
    Ok(out)
}

/// File đã đổi so với HEAD trong working tree (gồm file chưa track và file đã xoá).
pub fn changed_files(root: &Path) -> Result<Vec<Change>> {
    let mut out = if has_head(root)? {
        parse_name_status(&git_ok(
            root,
            &[
                "diff",
                "HEAD",
                "-M",
                "--name-status",
                "-z",
                "--diff-filter=AMRTD",
            ],
        )?)?
    } else {
        split_z(&git_ok(root, &["ls-files", "-z", "--cached"])?)
            .into_iter()
            .map(|path| Change {
                path,
                base: None,
                deleted: false,
            })
            .collect()
    };
    for path in split_z(&git_ok(
        root,
        &["ls-files", "-z", "--others", "--exclude-standard"],
    )?) {
        out.push(Change {
            path,
            base: None,
            deleted: false,
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out.dedup_by(|a, b| a.path == b.path);
    Ok(out)
}

/// File đã stage so với HEAD (cho pre-commit). Repo chưa có commit nào thì mọi file là mới.
pub fn staged_files(root: &Path) -> Result<Vec<Change>> {
    let mut args = vec!["diff", "--cached", "-M", "--name-status", "-z"];
    args.push("--diff-filter=AMRTD");
    parse_name_status(&git_ok(root, &args)?)
}

/// Đọc nhiều blob trong một lần gọi git (`cat-file --batch`). Mỗi spec dạng `HEAD:path` hoặc `:path`.
/// Kết quả `None` = object không tồn tại (file mới).
pub fn blobs(root: &Path, specs: &[String]) -> Result<Vec<Option<Vec<u8>>>> {
    if specs.is_empty() {
        return Ok(Vec::new());
    }
    if let Some(bad) = specs.iter().find(|s| s.contains('\n')) {
        bail!("đường dẫn chứa ký tự xuống dòng, git cat-file không đọc được: {bad:?}");
    }
    let mut child = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("không chạy được `git cat-file`")?;
    let input: String = specs.iter().map(|s| format!("{s}\n")).collect();
    let mut stdin = child
        .stdin
        .take()
        .context("git cat-file: không mở được stdin")?;
    // Ghi ở luồng riêng để không kẹt khi stdout đầy.
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let mut raw = Vec::new();
    child
        .stdout
        .take()
        .context("git cat-file: không mở được stdout")?
        .read_to_end(&mut raw)?;
    writer
        .join()
        .map_err(|_| anyhow::anyhow!("git cat-file: luồng ghi bị lỗi"))??;
    let status = child.wait()?;
    if !status.success() {
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            e.read_to_string(&mut err)?;
        }
        bail!("git cat-file lỗi: {}", err.trim());
    }
    parse_batch(&raw, specs.len())
}

fn parse_batch(raw: &[u8], n: usize) -> Result<Vec<Option<Vec<u8>>>> {
    let mut out = Vec::with_capacity(n);
    let mut pos = 0;
    for _ in 0..n {
        let nl = raw[pos..]
            .iter()
            .position(|b| *b == b'\n')
            .context("git cat-file: thiếu dòng đầu")?;
        let header = String::from_utf8_lossy(&raw[pos..pos + nl]).into_owned();
        pos += nl + 1;
        if header.ends_with(" missing") {
            out.push(None);
            continue;
        }
        let fields: Vec<&str> = header.split(' ').collect();
        let (Some(kind), Some(size)) = (fields.get(1), fields.get(2)) else {
            bail!("git cat-file: dòng đầu lạ `{header}`");
        };
        if *kind != "blob" {
            bail!("git cat-file: `{header}` không phải file");
        }
        let size: usize = size.parse().context("git cat-file: kích thước sai")?;
        let end = pos + size;
        if end > raw.len() {
            bail!("git cat-file: dữ liệu bị cắt");
        }
        out.push(Some(raw[pos..end].to_vec()));
        pos = end + 1; // bỏ '\n' sau nội dung
    }
    Ok(out)
}

/// Kích thước của nhiều blob (`cat-file --batch-check`), không đọc nội dung. Object phải tồn tại.
pub fn blob_sizes(root: &Path, specs: &[String]) -> Result<Vec<u64>> {
    if specs.is_empty() {
        return Ok(Vec::new());
    }
    let mut child = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["cat-file", "--batch-check"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("không chạy được `git cat-file`")?;
    let input: String = specs.iter().map(|s| format!("{s}\n")).collect();
    child
        .stdin
        .take()
        .context("git cat-file: không mở được stdin")?
        .write_all(input.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "git cat-file --batch-check lỗi: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| {
            l.rsplit(' ')
                .next()
                .and_then(|s| s.parse().ok())
                .filter(|_| !l.ends_with(" missing"))
                .with_context(|| format!("git cat-file --batch-check: `{l}`"))
        })
        .collect()
}

/// File nhị phân trong index (git tự nhận diện, `--numstat` ghi `-`).
pub fn staged_binaries(root: &Path) -> Result<std::collections::HashSet<String>> {
    let raw = git_ok(
        root,
        &["diff", "--cached", "--no-renames", "--numstat", "-z"],
    )?;
    Ok(split_z(&raw)
        .into_iter()
        .filter_map(|e| {
            let mut p = e.splitn(3, '\t');
            let (added, _, path) = (p.next()?, p.next()?, p.next()?);
            (added == "-").then(|| path.to_string())
        })
        .collect())
}

/// Đường dẫn thư mục hooks thật của repo (tôn trọng core.hooksPath / worktree).
pub fn hooks_dir(root: &Path) -> Result<PathBuf> {
    let p = PathBuf::from(
        String::from_utf8_lossy(&git_ok(root, &["rev-parse", "--git-path", "hooks"])?).trim(),
    );
    Ok(if p.is_absolute() { p } else { root.join(p) })
}

#[cfg(test)]
pub mod testutil {
    use std::path::Path;
    use std::process::Command;

    pub fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Repo git tạm có sẵn identity.
    pub fn repo() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        git(d.path(), &["init", "-q"]);
        git(d.path(), &["config", "user.email", "t@t"]);
        git(d.path(), &["config", "user.name", "t"]);
        d
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::{git as run, repo};
    use super::*;

    #[test]
    fn nhan_doi_ten_xoa_va_file_moi() {
        let d = repo();
        std::fs::write(d.path().join("a.rb"), "x = 1\n").unwrap();
        std::fs::write(d.path().join("b.rb"), "y = 1\n").unwrap();
        run(d.path(), &["add", "."]);
        run(d.path(), &["commit", "-qm", "i"]);
        run(d.path(), &["mv", "a.rb", "c.rb"]);
        std::fs::remove_file(d.path().join("b.rb")).unwrap();
        std::fs::write(d.path().join("n.rb"), "z\n").unwrap();
        let c = changed_files(d.path()).unwrap();
        assert_eq!(
            c,
            vec![
                Change {
                    path: "b.rb".into(),
                    base: Some("b.rb".into()),
                    deleted: true
                },
                Change {
                    path: "c.rb".into(),
                    base: Some("a.rb".into()),
                    deleted: false
                },
                Change {
                    path: "n.rb".into(),
                    base: None,
                    deleted: false
                },
            ]
        );
        let s = staged_files(d.path()).unwrap();
        assert_eq!(s[0].base.as_deref(), Some("a.rb"));
        let b = blobs(
            d.path(),
            &["HEAD:a.rb".into(), "HEAD:n.rb".into(), ":c.rb".into()],
        )
        .unwrap();
        assert_eq!(b[0].as_deref(), Some(&b"x = 1\n"[..]));
        assert_eq!(b[1], None);
        assert_eq!(b[2].as_deref(), Some(&b"x = 1\n"[..]));
    }

    #[test]
    fn repo_chua_commit_va_ngoai_repo() {
        let d = repo();
        std::fs::write(d.path().join("a.rb"), "x\n").unwrap();
        run(d.path(), &["add", "."]);
        let s = staged_files(d.path()).unwrap();
        assert_eq!(s[0].base, None);
        assert_eq!(changed_files(d.path()).unwrap()[0].base, None);
        let plain = tempfile::tempdir().unwrap();
        assert_eq!(toplevel(plain.path()).unwrap(), None);
        assert!(changed_files(plain.path()).is_err());
    }
}
