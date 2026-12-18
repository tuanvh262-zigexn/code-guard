//! Trạng thái theo phiên Claude Code (`session_id` trong input của hook; agent con dùng chung
//! `session_id` của phiên chính): file phiên đã ghi, và mốc giờ bắt đầu của từng lệnh Bash.
//!
//! Đặt ngoài repo (`$XDG_CACHE_HOME/aiguard/sessions/<session_id>/`, mặc định `~/.cache/...`) vì
//! một phiên có thể chạm nhiều repo và `cd` qua lại giữa chúng. Thư mục này nằm trong vùng được bảo
//! vệ (AI không ghi được). Hỏng hay mất trạng thái thì hook Stop vẫn kiểm (mọi file đã đổi), pre-commit
//! và CI không dùng tới trạng thái này.

use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Phiên không đụng tới quá chừng này thì xoá trạng thái.
const TTL: Duration = Duration::from_secs(7 * 24 * 3600);
const WRITTEN: &str = "written";
const BASH_PREFIX: &str = "bash-";

/// Id dùng được làm tên file (chỉ chữ, số, `_`, `-`).
pub fn safe_id(id: &str) -> Option<&str> {
    (!id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
    .then_some(id)
}

#[cfg(test)]
fn base_dir() -> Result<PathBuf> {
    // Test không ghi vào cache thật của người chạy test.
    static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    Ok(DIR
        .get_or_init(|| tempfile::tempdir().expect("tạo thư mục tạm"))
        .path()
        .to_path_buf())
}

#[cfg(not(test))]
fn base_dir() -> Result<PathBuf> {
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".cache"))
        })
        .context("không có HOME / XDG_CACHE_HOME để lưu trạng thái phiên")?;
    Ok(cache.join("aiguard/sessions"))
}

pub struct Session {
    dir: PathBuf,
}

impl Session {
    /// Trạng thái của phiên `id`; tạo thư mục nếu chưa có (và dọn phiên cũ khi tạo mới).
    pub fn open(id: &str) -> Result<Session> {
        let id = safe_id(id).with_context(|| format!("session_id `{id}` không hợp lệ"))?;
        Self::open_in(&base_dir()?, id)
    }

    fn open_in(base: &Path, id: &str) -> Result<Session> {
        let dir = base.join(id);
        if !dir.is_dir() {
            prune(base);
            std::fs::create_dir_all(&dir).with_context(|| format!("tạo {}", dir.display()))?;
        }
        refuse_symlink(&dir)?;
        Ok(Session { dir })
    }

    /// Ghi thêm các file (đường dẫn tuyệt đối, đã chuẩn hoá) phiên vừa ghi.
    pub fn record_written(&self, files: &[PathBuf]) -> Result<()> {
        if files.is_empty() {
            return Ok(());
        }
        let path = self.dir.join(WRITTEN);
        refuse_symlink(&path)?;
        let mut text = String::new();
        for f in files {
            let s = f.to_string_lossy();
            if s.contains('\n') {
                continue;
            }
            text.push_str(&s);
            text.push('\n');
        }
        // Một lần write với O_APPEND: các hook chạy song song không chen vào giữa dòng của nhau.
        let mut out = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("mở {}", path.display()))?;
        out.write_all(text.as_bytes())
            .with_context(|| format!("ghi {}", path.display()))
    }

    /// Các file phiên đã ghi.
    pub fn written(&self) -> Result<BTreeSet<PathBuf>> {
        let path = self.dir.join(WRITTEN);
        match crate::git::read_state(&path)? {
            None => Ok(BTreeSet::new()),
            Some(t) => Ok(t
                .lines()
                .filter(|l| !l.is_empty())
                .map(PathBuf::from)
                .collect()),
        }
    }

    /// Ghi mốc bắt đầu lệnh Bash `tool_use_id` (nano giây từ epoch) và các repo lúc đó.
    pub fn mark_bash(&self, tool_use_id: &str, start: u128, roots: &[PathBuf]) -> Result<()> {
        let id = safe_id(tool_use_id)
            .with_context(|| format!("tool_use_id `{tool_use_id}` không hợp lệ"))?;
        let mut text = start.to_string();
        for r in roots {
            text.push('\n');
            text.push_str(&r.to_string_lossy());
        }
        crate::git::write_state(&self.dir.join(format!("{BASH_PREFIX}{id}")), &text)
    }

    /// Lấy và xoá mốc của lệnh Bash; chưa có thì `None`.
    pub fn take_bash(&self, tool_use_id: &str) -> Result<Option<(u128, Vec<PathBuf>)>> {
        let id = safe_id(tool_use_id)
            .with_context(|| format!("tool_use_id `{tool_use_id}` không hợp lệ"))?;
        let path = self.dir.join(format!("{BASH_PREFIX}{id}"));
        let Some(text) = crate::git::read_state(&path)? else {
            return Ok(None);
        };
        let _ = std::fs::remove_file(&path);
        let mut lines = text.lines();
        let start = lines
            .next()
            .and_then(|l| l.trim().parse().ok())
            .with_context(|| format!("mốc giờ hỏng ở {}", path.display()))?;
        Ok(Some((start, lines.map(PathBuf::from).collect())))
    }
}

fn refuse_symlink(p: &Path) -> Result<()> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() => {
            bail!("{} là symlink; xoá nó rồi chạy lại", p.display())
        }
        _ => Ok(()),
    }
}

/// Xoá trạng thái của phiên lâu không dùng. Lỗi thì bỏ qua: chỉ là dọn rác.
fn prune(base: &Path) {
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    for e in entries.flatten() {
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > TTL);
        if old && e.file_type().is_ok_and(|t| t.is_dir()) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ghi_va_doc_trang_thai_phien() {
        let d = tempfile::tempdir().unwrap();
        let s = Session::open_in(d.path(), "sess-1").unwrap();
        assert!(s.written().unwrap().is_empty());
        s.record_written(&[PathBuf::from("/r/a.rb"), PathBuf::from("/r/b.rb")])
            .unwrap();
        s.record_written(&[PathBuf::from("/r/a.rb")]).unwrap();
        assert_eq!(s.written().unwrap().len(), 2);
        s.mark_bash("toolu_1", 42, &[PathBuf::from("/r"), PathBuf::from("/q")])
            .unwrap();
        let (t, roots) = s.take_bash("toolu_1").unwrap().unwrap();
        assert_eq!((t, roots.len()), (42, 2));
        assert!(s.take_bash("toolu_1").unwrap().is_none());
        assert!(s.mark_bash("../x", 1, &[]).is_err());
        assert!(safe_id("a/b").is_none() && safe_id("").is_none());
    }
}
