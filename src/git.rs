//! Gọi git CLI: tìm gốc repo, file đã đổi, nội dung ở HEAD / index.

use anyhow::{Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;

fn git(root: &Path, args: &[&str]) -> Result<std::process::Output> {
    Ok(Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()?)
}

/// Gốc repo chứa `dir`; `None` nếu không nằm trong repo git.
pub fn toplevel(dir: &Path) -> Option<PathBuf> {
    let out = git(dir, &["rev-parse", "--show-toplevel"]).ok()?;
    out.status
        .success()
        .then(|| PathBuf::from(String::from_utf8_lossy(&out.stdout).trim()))
}

fn split_z(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

/// File đã thêm/sửa so với HEAD (gồm cả file chưa track), không gồm file đã xoá.
pub fn changed_files(root: &Path) -> Result<Vec<String>> {
    let mut files = Vec::new();
    if has_head(root) {
        let out = git(
            root,
            &["diff", "HEAD", "--name-only", "-z", "--diff-filter=ACMR"],
        )?;
        if !out.status.success() {
            bail!("git diff lỗi: {}", String::from_utf8_lossy(&out.stderr));
        }
        files.extend(split_z(&out.stdout));
    } else {
        let out = git(root, &["ls-files", "-z", "--cached"])?;
        files.extend(split_z(&out.stdout));
    }
    let out = git(root, &["ls-files", "-z", "--others", "--exclude-standard"])?;
    files.extend(split_z(&out.stdout));
    files.sort();
    files.dedup();
    Ok(files)
}

/// File đã stage (cho pre-commit).
pub fn staged_files(root: &Path) -> Result<Vec<String>> {
    let out = git(
        root,
        &[
            "diff",
            "--cached",
            "--name-only",
            "-z",
            "--diff-filter=ACMR",
        ],
    )?;
    if !out.status.success() {
        bail!(
            "git diff --cached lỗi: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(split_z(&out.stdout))
}

fn has_head(root: &Path) -> bool {
    git(root, &["rev-parse", "--verify", "-q", "HEAD"]).is_ok_and(|o| o.status.success())
}

fn show(root: &Path, spec: &str) -> Option<String> {
    let out = git(root, &["show", spec]).ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Nội dung file ở HEAD; `None` nếu file mới (chưa có ở HEAD).
pub fn head_content(root: &Path, rel: &str) -> Option<String> {
    show(root, &format!("HEAD:{rel}"))
}

/// Nội dung file trong index (bản sắp commit).
pub fn staged_content(root: &Path, rel: &str) -> Option<String> {
    show(root, &format!(":{rel}"))
}

/// Đường dẫn thư mục hooks thật của repo (tôn trọng core.hooksPath / worktree).
pub fn hooks_dir(root: &Path) -> Result<PathBuf> {
    let out = git(root, &["rev-parse", "--git-path", "hooks"])?;
    if !out.status.success() {
        bail!("không phải repo git: {}", root.display());
    }
    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    Ok(if p.is_absolute() { p } else { root.join(p) })
}
