//! `codeguard setup`: cắm codeguard vào Claude Code ở mức người dùng (mọi dự án trên máy):
//! MCP server qua `claude mcp add --scope user`, hook trong `~/.claude/settings.json`.

use crate::init::{
    ASK_TOOLS, merge_ask_permissions, merge_claude_hooks, read_json, remove_claude_hooks,
};
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct Options {
    pub mcp: bool,
    pub hooks: bool,
    pub uninstall: bool,
    /// Sau khi cập nhật: chỉ làm mới phần đã cài (hook có sẵn, MCP đã đăng ký), không thêm phần mới.
    pub refresh: bool,
}

/// settings đã có hook codeguard chưa.
fn has_codeguard_hooks(settings: &Value) -> bool {
    let mut probe = settings.clone();
    remove_claude_hooks(&mut probe)
}

fn home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .context("không đọc được biến HOME")
}

/// Đường dẫn tuyệt đối của chính binary này (Claude Code có thể không có thư mục cài trong PATH).
fn program() -> Result<String> {
    let exe = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .context("không xác định được đường dẫn của codeguard")?;
    exe.to_str()
        .map(str::to_string)
        .context("đường dẫn của codeguard không phải UTF-8")
}

/// Ghi JSON: theo symlink tới file thật (dotfiles hay dùng link), ghi file tạm rồi đổi tên; giữ
/// một bản sao lần đầu sửa.
fn save_json(path: &Path, v: &Value, log: &mut Vec<String>) -> Result<()> {
    let target = if path.exists() {
        path.canonicalize()?
    } else {
        path.to_path_buf()
    };
    if let Some(dir) = target.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let backup = target.with_extension("json.codeguard-bak");
    if target.exists() && !backup.exists() {
        std::fs::copy(&target, &backup).with_context(|| format!("sao lưu {}", target.display()))?;
        log.push(format!(
            "sao lưu {} -> {}",
            target.display(),
            backup.display()
        ));
    }
    let tmp = target.with_extension(format!("json.tmp{}", std::process::id()));
    std::fs::write(&tmp, serde_json::to_string_pretty(v)? + "\n")
        .with_context(|| format!("ghi {}", tmp.display()))?;
    std::fs::rename(&tmp, &target).with_context(|| format!("ghi {}", target.display()))
}

fn claude(args: &[&str]) -> Result<Option<std::process::Output>> {
    match Command::new("claude").args(args).output() {
        Ok(o) => Ok(Some(o)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("chạy `claude`"),
    }
}

fn mcp_add_command(prog: &str) -> String {
    format!(
        "claude mcp add --scope user codeguard -- {} serve",
        crate::init::hook_program(prog)
    )
}

fn setup_mcp(prog: &str, refresh: bool, log: &mut Vec<String>) -> Result<()> {
    let Some(get) = claude(&["mcp", "get", "codeguard"])? else {
        if refresh {
            return Ok(());
        }
        log.push(format!(
            "không thấy lệnh `claude` trong PATH: tự chạy `{}`",
            mcp_add_command(prog)
        ));
        return Ok(());
    };
    let current = String::from_utf8_lossy(&get.stdout).into_owned();
    if get.status.success() && current.contains(prog) && current.contains("serve") {
        log.push("MCP server codeguard đã đăng ký (mức user), giữ nguyên".into());
        return Ok(());
    }
    if refresh && !get.status.success() {
        return Ok(());
    }
    if get.status.success() {
        // Đăng ký cũ trỏ tới chỗ khác (cài lại): bỏ bản ở mức user rồi thêm lại.
        claude(&["mcp", "remove", "--scope", "user", "codeguard"])?;
    }
    let add = claude(&[
        "mcp",
        "add",
        "--scope",
        "user",
        "codeguard",
        "--",
        prog,
        "serve",
    ])?
    .context("lệnh `claude` biến mất giữa chừng")?;
    if !add.status.success() {
        bail!(
            "`{}` lỗi: {}{}",
            mcp_add_command(prog),
            String::from_utf8_lossy(&add.stdout).trim(),
            String::from_utf8_lossy(&add.stderr).trim()
        );
    }
    log.push(format!(
        "đăng ký MCP server codeguard mức user ({prog} serve)"
    ));
    Ok(())
}

fn remove_mcp(log: &mut Vec<String>) -> Result<()> {
    match claude(&["mcp", "remove", "--scope", "user", "codeguard"])? {
        None => log.push(
            "không thấy lệnh `claude`: tự chạy `claude mcp remove --scope user codeguard`".into(),
        ),
        Some(o) if o.status.success() => log.push("bỏ MCP server codeguard (mức user)".into()),
        Some(_) => log.push("MCP server codeguard mức user chưa đăng ký".into()),
    }
    Ok(())
}

pub fn setup(opts: &Options) -> Result<Vec<String>> {
    let mut log = Vec::new();
    let prog = program()?;
    let settings_path = home()?.join(".claude/settings.json");
    if opts.uninstall {
        if opts.mcp {
            remove_mcp(&mut log)?;
        }
        if opts.hooks && settings_path.exists() {
            let mut s = read_json(&settings_path)?;
            if remove_claude_hooks(&mut s) {
                save_json(&settings_path, &s, &mut log)?;
                log.push(format!(
                    "bỏ hook codeguard khỏi {}",
                    settings_path.display()
                ));
            }
        }
        return Ok(log);
    }
    if opts.mcp {
        setup_mcp(&prog, opts.refresh, &mut log)?;
    }
    if opts.hooks {
        let mut s = read_json(&settings_path)?;
        if opts.refresh && !has_codeguard_hooks(&s) {
            return Ok(log);
        }
        let hooks = merge_claude_hooks(&mut s, &prog)?;
        let ask = merge_ask_permissions(&mut s)?;
        if hooks || ask {
            save_json(&settings_path, &s, &mut log)?;
        }
        log.push(if hooks {
            format!(
                "thêm hook SessionStart / PreToolUse / PostToolUse / Stop vào {}",
                settings_path.display()
            )
        } else {
            "hook codeguard đã có, giữ nguyên".into()
        });
        if ask {
            log.push(format!(
                "{} luôn hỏi bạn trước khi chạy (permissions.ask)",
                ASK_TOOLS.join(", ")
            ));
        }
    }
    Ok(log)
}
