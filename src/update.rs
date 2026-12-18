//! Cập nhật aiguard từ nhánh main trên GitHub (cách cài `cargo install --git`): `aiguard update`
//! build lại bằng cargo, và nhắc có bản mới (hook SessionStart, tối đa một lần mỗi ngày). Bản mới =
//! `version` trong Cargo.toml trên main cao hơn bản đang chạy. Đọc Cargo.toml bằng `curl`.

use anyhow::{Context, Result, bail};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime};

const REPO: &str = "tuanvh262-zigexn/code-guard";
const CURRENT: &str = env!("CARGO_PKG_VERSION");
/// Biến môi trường tắt việc tự kiểm tra bản mới (máy không ra mạng, CI).
pub const NO_CHECK_ENV: &str = "AIGUARD_NO_UPDATE_CHECK";
/// Lệnh cài, in cho người dùng và chạy trong `aiguard update`.
pub const INSTALL_ARGS: &[&str] = &[
    "install",
    "--git",
    "https://github.com/tuanvh262-zigexn/code-guard",
    "--locked",
    "--force",
];

/// "0.1.10" -> (0, 1, 10); bỏ tiền tố `v`.
fn parse(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.trim().trim_start_matches('v').split('.');
    let n = |s: Option<&str>| s?.parse::<u64>().ok();
    let r = (n(it.next())?, n(it.next())?, n(it.next())?);
    it.next().is_none().then_some(r)
}

fn curl(url: &str, timeout_secs: u64) -> Result<Vec<u8>> {
    let out = Command::new("curl")
        .args(["-fsSL", "--max-time", &timeout_secs.to_string(), url])
        .output()
        .context("không chạy được `curl`")?;
    if !out.status.success() {
        bail!(
            "curl {url} lỗi: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

/// `version` của mục `[package]` trong Cargo.toml.
fn package_version(toml: &str) -> Option<String> {
    let mut in_package = false;
    for line in toml.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_package = t == "[package]";
            continue;
        }
        if in_package
            && let Some(rest) = t.strip_prefix("version")
            && let Some(v) = rest.trim_start().strip_prefix('=')
        {
            let v = v.trim().trim_matches('"');
            return parse(v).is_some().then(|| v.to_string());
        }
    }
    None
}

/// Version trên nhánh main (ví dụ `0.3.1`).
fn latest_version(timeout_secs: u64) -> Result<String> {
    let url = format!("https://raw.githubusercontent.com/{REPO}/main/Cargo.toml");
    let body =
        String::from_utf8(curl(&url, timeout_secs)?).context("Cargo.toml không phải UTF-8")?;
    package_version(&body).context("Cargo.toml trên main không có `version` dạng X.Y.Z")
}

fn newer(version: &str) -> bool {
    matches!((parse(version), parse(CURRENT)), (Some(a), Some(b)) if a > b)
}

/// Lệnh cài cho người dùng gõ.
fn install_command() -> String {
    format!("cargo {}", INSTALL_ARGS.join(" "))
}

/// Thư mục cargo cài binary vào (`$CARGO_HOME/bin`, mặc định `~/.cargo/bin`).
fn cargo_bin() -> Option<PathBuf> {
    std::env::var_os("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".cargo"))
        })
        .map(|d| d.join("bin"))
}

/// `aiguard update [--check]`: có bản mới trên main thì build lại bằng cargo (khoảng một phút) rồi
/// để chính bản mới làm mới hook / MCP.
pub fn update(check_only: bool) -> Result<Vec<String>> {
    let latest = latest_version(20)?;
    if !newer(&latest) {
        return Ok(vec![format!("đang dùng bản mới nhất ({CURRENT})")]);
    }
    if check_only {
        return Ok(vec![format!(
            "có bản mới {latest} (đang dùng {CURRENT}); chạy `aiguard update` để cài"
        )]);
    }
    eprintln!("Đang build aiguard {latest} từ main (khoảng một phút)...");
    let status = Command::new("cargo")
        .args(INSTALL_ARGS)
        .status()
        .context("không chạy được `cargo` (cài Rust: https://rustup.rs)")?;
    if !status.success() {
        bail!("`{}` lỗi (xem log phía trên)", install_command());
    }
    // Bản cũ có thể đang chờ nhắc: xoá dấu kiểm tra để lần sau kiểm lại theo bản mới.
    if let Some(p) = check_stamp() {
        let _ = std::fs::remove_file(p);
    }
    let installed = cargo_bin()
        .map(|d| d.join("aiguard"))
        .filter(|p| p.is_file())
        .context("cargo báo cài xong nhưng không thấy aiguard trong thư mục bin của cargo")?;
    let mut log = vec![format!(
        "đã cập nhật {CURRENT} -> {latest} ({})",
        installed.display()
    )];
    let running = std::env::current_exe().and_then(|p| p.canonicalize()).ok();
    if running.as_deref() != installed.canonicalize().ok().as_deref() {
        log.push(format!(
            "lưu ý: lệnh `aiguard` vừa chạy là {}, không phải bản cargo vừa cài; xoá bản đó hoặc đưa {} lên đầu PATH",
            running.map_or("?".into(), |p| p.display().to_string()),
            installed.parent().map_or("?".into(), |p| p.display().to_string())
        ));
    }
    // Bản mới có thể thêm / đổi hook: để chính bản mới làm mới phần người dùng đã cài.
    let refreshed = Command::new(&installed)
        .args(["setup", "--refresh"])
        .output()
        .context("chạy `aiguard setup --refresh`")?;
    let text = String::from_utf8_lossy(&refreshed.stdout);
    log.extend(text.lines().map(|l| l.trim_start_matches("- ").to_string()));
    if !refreshed.status.success() {
        log.push(format!(
            "làm mới hook / MCP lỗi, chạy tay `aiguard setup`: {}",
            String::from_utf8_lossy(&refreshed.stderr).trim()
        ));
    }
    log.push("Thoát hẳn Claude Code rồi mở lại để hook và MCP dùng bản mới.".into());
    Ok(log)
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
    Some(base.join("aiguard/update-check"))
}

/// Nhắc có bản mới, cho hook SessionStart. Kiểm tối đa một lần mỗi ngày, chờ mạng tối đa 3 giây;
/// lỗi mạng thì im lặng (không chặn phiên làm việc vì không ra được GitHub). Version trên main được
/// nhớ lại nên những lần mở phiên khác trong ngày vẫn nhắc mà không gọi mạng.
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
        let tag = latest_version(3).ok()?;
        if let Some(dir) = stamp.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(&stamp, &tag);
        tag
    };
    newer(&tag).then(|| {
        format!(
            "Có bản aiguard mới {tag} trên main (đang dùng {CURRENT}). Báo người dùng ngay đầu câu trả lời: tự chạy `aiguard update` trong terminal (build lại khoảng một phút; hoặc `{}` rồi `aiguard setup`), sau đó thoát hẳn Claude Code rồi mở lại. AI không được tự chạy các lệnh này.",
            install_command()
        )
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

    #[test]
    fn doc_version_cua_package() {
        let toml = "[workspace]\nversion = \"9.9.9\"\n\n[package]\nname = \"aiguard\"\nversion = \"0.3.1\"\n\n[dependencies]\nx = { version = \"1.0.0\" }\n";
        assert_eq!(package_version(toml).as_deref(), Some("0.3.1"));
        assert_eq!(package_version("[package]\nversion = \"abc\"\n"), None);
        assert_eq!(
            package_version("[dependencies]\nversion = \"1.0.0\"\n"),
            None
        );
        assert_eq!(
            package_version(include_str!("../Cargo.toml")).as_deref(),
            Some(CURRENT)
        );
    }
}
