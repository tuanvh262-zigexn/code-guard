//! Cập nhật codeguard từ GitHub Releases: `codeguard update`, và nhắc có bản mới (hook SessionStart,
//! tối đa một lần mỗi ngày). Tải bằng `curl`, giải nén bằng `tar` (có sẵn trên macOS / Linux), kiểm
//! SHA256 trước khi thay binary.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

const REPO: &str = "tuanvh262-zigexn/code-guard";
const CURRENT: &str = env!("CARGO_PKG_VERSION");
/// Biến môi trường tắt việc tự kiểm tra bản mới (máy không ra mạng, CI).
pub const NO_CHECK_ENV: &str = "CODEGUARD_NO_UPDATE_CHECK";

/// Target của bản phát hành ứng với máy đang chạy.
fn target() -> Result<&'static str> {
    Ok(match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        ("linux", "x86_64") => "x86_64-unknown-linux-gnu",
        ("linux", "aarch64") => "aarch64-unknown-linux-gnu",
        (os, arch) => bail!("chưa có bản dựng sẵn cho {os}/{arch}; cài bằng cargo install"),
    })
}

/// "0.1.10" -> (0, 1, 10); bỏ tiền tố `v`.
fn parse(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.trim().trim_start_matches('v').split('.');
    let n = |s: Option<&str>| s?.parse::<u64>().ok();
    let r = (n(it.next())?, n(it.next())?, n(it.next())?);
    it.next().is_none().then_some(r)
}

fn curl(args: &[&str], timeout_secs: u64) -> Result<Vec<u8>> {
    let out = Command::new("curl")
        .args(["-fsSL", "--max-time", &timeout_secs.to_string()])
        .args(args)
        .output()
        .context("không chạy được `curl`")?;
    if !out.status.success() {
        bail!(
            "curl {} lỗi: {}",
            args.last().unwrap_or(&""),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

/// Tag bản phát hành mới nhất (ví dụ `v0.1.2`).
fn latest_tag(timeout_secs: u64) -> Result<String> {
    let body = curl(
        &[
            "-H",
            "Accept: application/vnd.github+json",
            &format!("https://api.github.com/repos/{REPO}/releases/latest"),
        ],
        timeout_secs,
    )?;
    let v: serde_json::Value =
        serde_json::from_slice(&body).context("trả lời của GitHub không phải JSON")?;
    let tag = v
        .get("tag_name")
        .and_then(|t| t.as_str())
        .context("GitHub không trả tag_name")?;
    if parse(tag).is_none() {
        bail!("tag `{tag}` không đúng dạng vX.Y.Z");
    }
    Ok(tag.to_string())
}

fn newer(tag: &str) -> bool {
    matches!((parse(tag), parse(CURRENT)), (Some(a), Some(b)) if a > b)
}

/// `codeguard update [--check]`.
pub fn update(check_only: bool) -> Result<Vec<String>> {
    let tag = latest_tag(20)?;
    if !newer(&tag) {
        return Ok(vec![format!("đang dùng bản mới nhất ({CURRENT})")]);
    }
    if check_only {
        return Ok(vec![format!(
            "có bản mới {tag} (đang dùng {CURRENT}); chạy `codeguard update` để cài"
        )]);
    }
    let target = target()?;
    let exe = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .context("không xác định được đường dẫn của codeguard")?;
    let dir = exe.parent().context("binary không có thư mục cha")?;
    let work = WorkDir::new()?;
    let name = format!("codeguard-{target}.tar.gz");
    let url = format!("https://github.com/{REPO}/releases/download/{tag}/{name}");
    let archive = work.path().join(&name);
    curl(&["-o", &archive.to_string_lossy(), &url], 300)?;
    let sums = String::from_utf8(curl(&[&format!("{url}.sha256")], 60)?)
        .context("file .sha256 không phải văn bản")?;
    let want = sums
        .split_whitespace()
        .next()
        .context("file .sha256 rỗng")?
        .to_ascii_lowercase();
    let got = sha256_file(&archive)?;
    if got != want {
        bail!("SHA256 của {name} không khớp (tải lỗi hoặc bị sửa): {got} != {want}");
    }
    let status = Command::new("tar")
        .arg("xzf")
        .arg(&archive)
        .current_dir(work.path())
        .status()
        .context("không chạy được `tar`")?;
    if !status.success() {
        bail!("giải nén {name} lỗi");
    }
    let new_bin = work.path().join(format!("codeguard-{target}/codeguard"));
    replace_exe(&new_bin, &exe, dir)?;
    // Bản cũ có thể đang chờ nhắc: xoá dấu kiểm tra để lần sau kiểm lại theo bản mới.
    if let Some(p) = check_stamp() {
        let _ = std::fs::remove_file(p);
    }
    let mut log = vec![format!(
        "đã cập nhật {CURRENT} -> {tag} ({})",
        exe.display()
    )];
    // Bản mới có thể thêm / đổi hook: để chính bản mới làm mới phần người dùng đã cài.
    let refreshed = Command::new(&exe)
        .args(["setup", "--refresh"])
        .output()
        .context("chạy `codeguard setup --refresh`")?;
    let text = String::from_utf8_lossy(&refreshed.stdout);
    log.extend(text.lines().map(|l| l.trim_start_matches("- ").to_string()));
    if !refreshed.status.success() {
        log.push(format!(
            "làm mới hook / MCP lỗi, chạy tay `codeguard setup`: {}",
            String::from_utf8_lossy(&refreshed.stderr).trim()
        ));
    }
    log.push("Mở lại Claude Code để hook và MCP dùng bản mới.".into());
    Ok(log)
}

/// Thư mục tạm riêng cho lần cập nhật, xoá khi xong (kể cả khi lỗi).
struct WorkDir(PathBuf);

impl WorkDir {
    fn new() -> Result<Self> {
        let p = std::env::temp_dir().join(format!("codeguard-update-{}", std::process::id()));
        // create_dir (không phải create_dir_all): thư mục đã có (ai đó đặt sẵn) thì báo lỗi.
        std::fs::create_dir(&p).with_context(|| format!("tạo {}", p.display()))?;
        Ok(Self(p))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sha256_file(p: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(p).with_context(|| format!("đọc {}", p.display()))?;
    Ok(format!("{:x}", Sha256::digest(&bytes)))
}

/// Chép binary mới vào cạnh binary cũ rồi đổi tên đè lên (một bước, không có lúc nửa vời; tiến
/// trình đang chạy bản cũ vẫn chạy tiếp).
fn replace_exe(new_bin: &Path, exe: &Path, dir: &Path) -> Result<()> {
    let ok = Command::new(new_bin)
        .arg("--version")
        .output()
        .with_context(|| format!("chạy thử {}", new_bin.display()))?;
    if !ok.status.success() {
        bail!("binary mới không chạy được trên máy này");
    }
    let staged = dir.join(format!(".codeguard.new{}", std::process::id()));
    std::fs::copy(new_bin, &staged).with_context(|| {
        format!(
            "ghi vào {} (cần quyền ghi thư mục cài; cài bằng sudo thì chạy lại bằng sudo)",
            dir.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&staged, exe).with_context(|| format!("thay {}", exe.display()))
}

/// File ghi lần kiểm tra bản mới gần nhất.
fn check_stamp() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".cache"))
        })?;
    Some(base.join("codeguard/update-check"))
}

/// Nhắc có bản mới, cho hook SessionStart. Kiểm tối đa một lần mỗi ngày, chờ mạng tối đa 3 giây;
/// lỗi mạng thì im lặng (không chặn phiên làm việc vì không ra được GitHub). Tag mới nhất được nhớ
/// lại nên những lần mở phiên khác trong ngày vẫn nhắc mà không gọi mạng.
pub fn notice() -> Option<String> {
    // Test không gọi mạng.
    if cfg!(test) || std::env::var_os(NO_CHECK_ENV).is_some_and(|v| !v.is_empty()) {
        return None;
    }
    let stamp = check_stamp()?;
    let fresh = std::fs::metadata(&stamp)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age < Duration::from_secs(24 * 3600));
    let tag = if fresh {
        std::fs::read_to_string(&stamp).ok()?.trim().to_string()
    } else {
        let tag = latest_tag(3).ok()?;
        if let Some(dir) = stamp.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(&stamp, &tag);
        tag
    };
    newer(&tag).then(|| {
        format!("Có bản codeguard mới {tag} (đang dùng {CURRENT}). Nhắc người dùng tự chạy `codeguard update` trong terminal (AI không được tự chạy).")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn so_sanh_version() {
        assert_eq!(parse("v0.1.10"), Some((0, 1, 10)));
        assert_eq!(parse("1.2"), None);
        assert_eq!(parse("v1.2.3-rc1"), None);
        assert!(parse("v0.1.10") > parse("v0.1.9"));
        assert!(newer("v99.0.0"));
        assert!(!newer(&format!("v{CURRENT}")));
        assert!(!newer("v0.0.1"));
        assert!(!newer("latest"));
    }
}
