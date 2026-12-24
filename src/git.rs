//! Gọi git CLI: tìm gốc repo, file đã đổi (kể cả đổi tên), nội dung ở HEAD / index.
//!
//! Lệnh git lỗi luôn là lỗi: guard không được báo "0 vi phạm" khi thực ra không kiểm được gì.

use anyhow::{Context, Result, bail};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Thời hạn mỗi lệnh git: repo hỏng / ổ mạng treo không được làm hook và MCP server đứng mãi.
const GIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

fn git(root: &Path, args: &[&str]) -> Result<crate::proc::Output> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(root).args(args);
    crate::proc::run(cmd, None, GIT_TIMEOUT, &format!("git {}", args.join(" ")))
        .context("chạy `git` (chưa cài?)")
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

/// Commit HEAD; repo chưa có commit thì chuỗi rỗng.
pub fn head_commit(root: &Path) -> Result<String> {
    if !has_head(root)? {
        return Ok(String::new());
    }
    Ok(
        String::from_utf8_lossy(&git_ok(root, &["rev-parse", "HEAD"])?)
            .trim()
            .to_string(),
    )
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

/// Mode của submodule (gitlink): không phải file, bỏ qua.
const GITLINK: &str = "160000";

/// Đọc `diff --raw -z`: `:100644 100644 <sha> <sha> M\0path\0`, đổi tên có thêm tên mới.
fn parse_raw(bytes: &[u8]) -> Result<Vec<Change>> {
    let mut out = Vec::new();
    let mut it = split_z(bytes).into_iter();
    while let Some(header) = it.next() {
        let fields: Vec<&str> = header.trim_start_matches(':').split(' ').collect();
        let [old_mode, new_mode, _, _, status] = fields[..] else {
            bail!("git diff --raw: dòng lạ `{header}`");
        };
        let path = it.next().context("git diff --raw thiếu đường dẫn")?;
        let renamed = status.starts_with(['R', 'C']);
        let new_path = if renamed {
            Some(it.next().context("git diff --raw thiếu tên mới")?)
        } else {
            None
        };
        if old_mode == GITLINK || new_mode == GITLINK {
            continue;
        }
        out.push(match (status.chars().next(), new_path) {
            (Some('R'), Some(new)) => Change {
                path: new,
                base: Some(path),
                deleted: false,
            },
            (Some('C'), Some(new)) => Change {
                path: new,
                base: None,
                deleted: false,
            },
            (Some('A'), _) => Change {
                path,
                base: None,
                deleted: false,
            },
            (Some('D'), _) => Change {
                base: Some(path.clone()),
                path,
                deleted: true,
            },
            (Some('M' | 'T'), _) => Change {
                base: Some(path.clone()),
                path,
                deleted: false,
            },
            _ => bail!("git diff --raw: trạng thái lạ `{status}`"),
        });
    }
    Ok(out)
}

const DIFF_RAW: &[&str] = &["-M", "--raw", "-z", "--diff-filter=AMRTD"];

/// File đã đổi so với HEAD trong working tree (gồm file chưa track và file đã xoá).
///
/// File chưa track được đưa vào một index tạm bằng `add -N`, để git nhận cả đổi tên làm bằng `mv`
/// thường (chưa `git add`); index thật không bị động tới.
pub fn changed_files(root: &Path) -> Result<Vec<Change>> {
    changed_files_vs(root, "HEAD")
}

/// Như `changed_files` nhưng so working tree với commit `rev` (điểm rẽ nhánh khi `check --base`).
pub fn changed_files_vs(root: &Path, rev: &str) -> Result<Vec<Change>> {
    let untracked_raw = git_ok(root, &["ls-files", "-z", "--others", "--exclude-standard"])?;
    let untracked = split_z(&untracked_raw);
    if rev == "HEAD" && !has_head(root)? {
        let mut out: Vec<Change> = split_z(&git_ok(root, &["ls-files", "-z", "--cached"])?)
            .into_iter()
            .chain(untracked)
            .map(|path| Change {
                path,
                base: None,
                deleted: false,
            })
            .collect();
        out.sort_by(|a, b| a.path.cmp(&b.path));
        out.dedup_by(|a, b| a.path == b.path);
        return Ok(out);
    }
    let mut args = vec!["diff", rev];
    args.extend(DIFF_RAW);
    if untracked.is_empty() {
        return parse_raw(&git_ok(root, &args)?);
    }
    let index = TempIndex::new(root)?;
    let mut add = Command::new("git");
    // Tên file là tên thật, không phải pathspec (`:x`, `*` không được hiểu là cú pháp);
    // `--sparse` để file mới ngoài vùng sparse-checkout vẫn được tính. Gửi bytes gốc, không qua UTF-8.
    add.arg("-C")
        .arg(root)
        .args([
            "--literal-pathspecs",
            "add",
            "-N",
            "--sparse",
            "--pathspec-from-file=-",
            "--pathspec-file-nul",
        ])
        .env("GIT_INDEX_FILE", &index.0);
    run_with_stdin(add, untracked_raw, "git add -N")?;
    let mut diff = Command::new("git");
    diff.arg("-C")
        .arg(root)
        .args(&args)
        .env("GIT_INDEX_FILE", &index.0);
    parse_raw(&run_with_stdin(
        diff,
        Vec::new(),
        &format!("git diff {rev}"),
    )?)
}

/// So với cái gì khi lấy dòng mới.
pub enum DiffAgainst {
    /// Working tree so với một commit (`HEAD`, hoặc điểm rẽ nhánh khi `check --base`).
    Worktree(String),
    /// Index so với HEAD (pre-commit).
    Index,
}

/// Diff `-U0` của các đường dẫn để biết dòng mới. Prefix `a/` `b/` đặt cứng, không theo cấu hình
/// git của người dùng (`diff.noprefix`, `diff.mnemonicPrefix`).
pub fn diff_u0(root: &Path, against: &DiffAgainst, paths: &[String]) -> Result<String> {
    if paths.is_empty() {
        return Ok(String::new());
    }
    let mut args = vec![
        "-c",
        "core.quotePath=false",
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "-U0",
        "-M",
    ];
    match against {
        DiffAgainst::Worktree(rev) => args.push(rev.as_str()),
        DiffAgainst::Index => args.extend(["--cached", "HEAD"]),
    }
    args.push("--");
    args.extend(paths.iter().map(String::as_str));
    Ok(String::from_utf8_lossy(&git_ok(root, &args)?).into_owned())
}

/// Trong `paths`, file còn thay đổi chưa stage (working tree khác index).
pub fn unstaged_paths(root: &Path, paths: &[String]) -> Result<std::collections::HashSet<String>> {
    if paths.is_empty() {
        return Ok(Default::default());
    }
    let mut args = vec![
        "-c",
        "core.quotePath=false",
        "diff",
        "--name-only",
        "-z",
        "--",
    ];
    args.extend(paths.iter().map(String::as_str));
    Ok(split_z(&git_ok(root, &args)?).into_iter().collect())
}

/// File đã sửa / chưa commit / chưa track (không tính file bị gitignore) nằm dưới `dir`, đường dẫn
/// tương đối từ gốc repo `root`.
pub fn dirty_under(root: &Path, dir: &Path) -> Result<Vec<String>> {
    let dir = dir.to_string_lossy();
    let out = git_ok(
        root,
        &[
            "-c",
            "core.quotePath=false",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--",
            &dir,
        ],
    )?;
    // Mỗi mục `XY path`; mục đổi tên có thêm một đường dẫn gốc ngay sau.
    let mut files = Vec::new();
    let mut parts = split_z(&out).into_iter();
    while let Some(e) = parts.next() {
        if e.len() > 3 {
            if e.starts_with('R') || e.starts_with('C') {
                parts.next();
            }
            files.push(e[3..].to_string());
        }
    }
    Ok(files)
}

/// Commit điểm rẽ nhánh của HEAD từ `base` (như `git merge-base base HEAD`).
pub fn merge_base(root: &Path, base: &str) -> Result<String> {
    if base.starts_with('-') {
        bail!("ref gốc không hợp lệ: {base}");
    }
    let mb = git_ok(root, &["merge-base", base, "HEAD"])
        .with_context(|| format!("không tìm được điểm rẽ nhánh với `{base}`"))?;
    Ok(String::from_utf8_lossy(&mb).trim().to_string())
}

/// File đổi trên nhánh hiện tại so với điểm rẽ nhánh từ `base` (như diff của PR).
/// Trả (commit điểm rẽ nhánh, các thay đổi).
pub fn range_changes(root: &Path, base: &str) -> Result<(String, Vec<Change>)> {
    let mb = merge_base(root, base)?;
    let mut args = vec!["diff", mb.as_str(), "HEAD"];
    args.extend(DIFF_RAW);
    let changes = parse_raw(&git_ok(root, &args)?)?;
    Ok((mb, changes))
}

/// Bản sao index nằm cạnh index thật (trong thư mục git, không ở /tmp dùng chung), tự xoá khi xong.
struct TempIndex(PathBuf);

impl TempIndex {
    fn new(root: &Path) -> Result<Self> {
        let real = PathBuf::from(
            String::from_utf8_lossy(&git_ok(root, &["rev-parse", "--git-path", "index"])?).trim(),
        );
        let real = if real.is_absolute() {
            real
        } else {
            root.join(real)
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let tmp = real.with_file_name(format!("aiguard-index-{}-{nanos}", std::process::id()));
        // Tạo mới (không đi theo file / symlink có sẵn) rồi mới chép nội dung.
        let mut dst = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("tạo {}", tmp.display()))?;
        let me = Self(tmp);
        match std::fs::File::open(&real) {
            Ok(mut src) => {
                std::io::copy(&mut src, &mut dst)
                    .with_context(|| format!("sao chép {}", real.display()))?;
            }
            // Repo có HEAD nhưng chưa có index (hiếm): index tạm rỗng, git coi như index trống.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                drop(dst);
                std::fs::remove_file(&me.0).ok();
            }
            Err(e) => return Err(e).with_context(|| format!("đọc {}", real.display())),
        }
        Ok(me)
    }
}

impl Drop for TempIndex {
    fn drop(&mut self) {
        // Xoá file tạm của chính mình; lỗi xoá không ảnh hưởng kết quả kiểm.
        let _ = std::fs::remove_file(&self.0);
    }
}

/// File đã stage so với HEAD (cho pre-commit). Repo chưa có commit nào thì mọi file là mới.
pub fn staged_files(root: &Path) -> Result<Vec<Change>> {
    let mut args = vec!["diff", "--cached"];
    args.extend(DIFF_RAW);
    parse_raw(&git_ok(root, &args)?)
}

/// Chạy lệnh, ghi `input` vào stdin ở luồng riêng (không kẹt khi stdout đầy), trả stdout.
fn run_with_stdin(cmd: Command, input: Vec<u8>, what: &str) -> Result<Vec<u8>> {
    let out = crate::proc::run(cmd, Some(input), GIT_TIMEOUT, what)?;
    if !out.status.success() {
        bail!(
            "{what} lỗi: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

fn cat_file(root: &Path, mode: &str, specs: &[String]) -> Result<Vec<u8>> {
    if let Some(bad) = specs.iter().find(|s| s.contains('\n')) {
        bail!("đường dẫn chứa ký tự xuống dòng, git cat-file không đọc được: {bad:?}");
    }
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(root).args(["cat-file", mode]);
    let input: String = specs.iter().map(|s| format!("{s}\n")).collect();
    run_with_stdin(cmd, input.into_bytes(), "git cat-file")
}

/// Đọc nhiều blob trong một lần gọi git (`cat-file --batch`). Mỗi spec dạng `HEAD:path` hoặc `:path`.
/// Kết quả `None` = object không tồn tại (file mới).
pub fn blobs(root: &Path, specs: &[String]) -> Result<Vec<Option<Vec<u8>>>> {
    if specs.is_empty() {
        return Ok(Vec::new());
    }
    parse_batch(&cat_file(root, "--batch", specs)?, specs.len())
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
    let raw = cat_file(root, "--batch-check", specs)?;
    String::from_utf8_lossy(&raw)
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

/// File trong working tree mà git biết (đã track hoặc chưa track nhưng không bị ignore), đường dẫn tương đối.
pub fn listed_files(root: &Path) -> Result<Vec<String>> {
    Ok(split_z(&git_ok(
        root,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ],
    )?))
}

/// Commit mà `rev` (branch, tag, sha, `pr-123`, `origin/main`...) trỏ tới, dạng sha đầy đủ.
pub fn verify_commit(root: &Path, rev: &str) -> Result<String> {
    if rev.starts_with('-') || rev.contains(char::is_whitespace) || rev.is_empty() {
        bail!("rev `{rev}` không hợp lệ");
    }
    let spec = format!("{rev}^{{commit}}");
    let out = git(root, &["rev-parse", "--verify", "--quiet", &spec])?;
    if !out.status.success() {
        bail!(
            "không thấy commit `{rev}` trong repo {} (fetch trước?)",
            root.display()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Mọi file (đường dẫn tương đối) có trong commit `sha`.
pub fn tree_files(root: &Path, sha: &str) -> Result<Vec<String>> {
    Ok(split_z(&git_ok(
        root,
        &["ls-tree", "-r", "-z", "--name-only", "--full-tree", sha],
    )?))
}

/// File trong commit `sha` có chứa chuỗi `needle` (so chữ, không regex).
pub fn grep_files(root: &Path, sha: &str, needle: &str) -> Result<Vec<String>> {
    let out = git(root, &["grep", "-l", "-z", "-F", "-I", "-e", needle, sha])?;
    match out.status.code() {
        Some(0) => {}
        // Không có dòng nào khớp.
        Some(1) if out.stderr.is_empty() => return Ok(Vec::new()),
        _ => bail!(
            "`git grep` lỗi ở {}: {}",
            root.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    }
    let prefix = format!("{sha}:");
    Ok(split_z(&out.stdout)
        .into_iter()
        .map(|p| p.strip_prefix(&prefix).map(str::to_string).unwrap_or(p))
        .collect())
}

/// Tên branch hiện tại; detached HEAD thì `None`.
pub fn current_branch(root: &Path) -> Result<Option<String>> {
    let out = git_ok(root, &["rev-parse", "--abbrev-ref", "HEAD"])?;
    let name = String::from_utf8_lossy(&out).trim().to_string();
    Ok((!name.is_empty() && name != "HEAD").then_some(name))
}

/// Gốc worktree chính khi `root` là một worktree phụ (`git worktree add`); `None` với worktree
/// chính, repo không có worktree chính (bare), hoặc ngoài git.
pub fn main_worktree(root: &Path) -> Result<Option<PathBuf>> {
    let abs = |s: &[u8]| {
        let p = PathBuf::from(String::from_utf8_lossy(s).trim());
        if p.is_absolute() { p } else { root.join(p) }
    };
    let Ok(out) = git_ok(root, &["rev-parse", "--git-dir", "--git-common-dir"]) else {
        return Ok(None);
    };
    let mut lines = out.split(|&b| b == b'\n').filter(|l| !l.is_empty());
    let (Some(dir), Some(common)) = (lines.next(), lines.next()) else {
        bail!("`git rev-parse --git-dir --git-common-dir` trả kết quả lạ");
    };
    let (dir, common) = (
        crate::engine::resolve(&abs(dir)),
        crate::engine::resolve(&abs(common)),
    );
    if dir == common || common.file_name().is_none_or(|n| n != ".git") {
        return Ok(None);
    }
    Ok(common.parent().map(Path::to_path_buf))
}

/// Đường dẫn thật của một mục trong thư mục git (`config`, `hooks`...), tôn trọng worktree.
pub fn git_path(root: &Path, name: &str) -> Result<PathBuf> {
    let p = PathBuf::from(
        String::from_utf8_lossy(&git_ok(root, &["rev-parse", "--git-path", name])?).trim(),
    );
    Ok(if p.is_absolute() { p } else { root.join(p) })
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

    #[test]
    fn doi_ten_chua_add_submodule_va_nhieu_file() {
        let d = repo();
        std::fs::write(d.path().join("a.rb"), "x = g rescue nil\nx = 2\nx = 3\n").unwrap();
        std::fs::write(d.path().join("t.rb"), "t\n").unwrap();
        run(d.path(), &["add", "."]);
        run(d.path(), &["commit", "-qm", "i"]);
        // mv thường (chưa git add) + sửa nhẹ: vẫn nhận là đổi tên; index thật không đổi.
        std::fs::rename(d.path().join("a.rb"), d.path().join("b.rb")).unwrap();
        std::fs::write(
            d.path().join("b.rb"),
            "x = g rescue nil\nx = 2\nx = 3\nx = 4\n",
        )
        .unwrap();
        // git rm --cached nhưng file vẫn trên đĩa: không coi là xoá.
        run(d.path(), &["rm", "-q", "--cached", "t.rb"]);
        // Tên giống cú pháp pathspec vẫn là tên file thật.
        std::fs::write(d.path().join(":x.rb"), "y\n").unwrap();
        let c = changed_files(d.path()).unwrap();
        assert_eq!(
            c,
            vec![
                Change {
                    path: ":x.rb".into(),
                    base: None,
                    deleted: false
                },
                Change {
                    path: "b.rb".into(),
                    base: Some("a.rb".into()),
                    deleted: false
                }
            ]
        );
        std::fs::remove_file(d.path().join(":x.rb")).unwrap();
        let names: Vec<String> = std::fs::read_dir(d.path().join(".git"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !names.iter().any(|n| n.starts_with("aiguard-index")),
            "{names:?}"
        );
        let staged = staged_files(d.path()).unwrap();
        assert_eq!(staged.len(), 1, "{staged:?}");
        assert!(staged[0].deleted);
        // Submodule (gitlink) bị bỏ qua.
        let sub = repo();
        std::fs::write(sub.path().join("s"), "s\n").unwrap();
        run(sub.path(), &["add", "."]);
        run(sub.path(), &["commit", "-qm", "s"]);
        let src = sub.path().to_string_lossy().into_owned();
        run(
            d.path(),
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                &src,
                "vendor/sub",
            ],
        );
        let staged = staged_files(d.path()).unwrap();
        assert!(staged.iter().all(|c| c.path != "vendor/sub"), "{staged:?}");
        let specs: Vec<String> = staged
            .iter()
            .filter(|c| !c.deleted)
            .map(|c| format!(":{}", c.path))
            .collect();
        blob_sizes(d.path(), &specs).unwrap();
        // Nhiều spec: không kẹt pipe.
        let many: Vec<String> = (0..20000).map(|_| "HEAD:t.rb".to_string()).collect();
        assert_eq!(blob_sizes(d.path(), &many).unwrap().len(), 20000);
    }
}

/// Ghi file trạng thái của aiguard trong thư mục git: ghi file tạm rồi `rename` (thay chính đường
/// dẫn, không đi theo symlink). Đường dẫn là symlink thì báo lỗi: ai đó cài link để hook ghi đè file khác.
pub fn write_state(path: &Path, content: &str) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => {
            bail!(
                "{} không phải file thường (symlink?); xoá nó rồi chạy lại",
                path.display()
            )
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("đọc {}", path.display())),
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .with_context(|| format!("tạo {}", tmp.display()))?;
    f.write_all(content.as_bytes())
        .and_then(|_| f.sync_all())
        .with_context(|| format!("ghi {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("ghi {}", path.display()))
}

/// Đọc file trạng thái; chưa có thì `None`. Symlink bị từ chối như `write_state`.
pub fn read_state(path: &Path) -> Result<Option<String>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => bail!(
            "{} không phải file thường (symlink?); xoá nó rồi chạy lại",
            path.display()
        ),
        Ok(_) => std::fs::read_to_string(path)
            .map(Some)
            .with_context(|| format!("đọc {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("đọc {}", path.display())),
    }
}
