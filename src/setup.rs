//! `aiguard setup`: cắm aiguard vào Claude Code ở mức người dùng (mọi dự án trên máy):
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

/// settings đã có hook aiguard chưa.
fn has_aiguard_hooks(settings: &Value) -> bool {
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
        .context("không xác định được đường dẫn của aiguard")?;
    exe.to_str()
        .map(str::to_string)
        .context("đường dẫn của aiguard không phải UTF-8")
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
    let backup = target.with_extension("json.aiguard-bak");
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
        "claude mcp add --scope user aiguard -- {} serve",
        crate::init::hook_program(prog)
    )
}

fn setup_mcp(prog: &str, refresh: bool, log: &mut Vec<String>) -> Result<()> {
    let Some(get) = claude(&["mcp", "get", "aiguard"])? else {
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
        log.push("MCP server aiguard đã đăng ký (mức user), giữ nguyên".into());
        return Ok(());
    }
    if refresh && !get.status.success() {
        return Ok(());
    }
    if get.status.success() {
        // Đăng ký cũ trỏ tới chỗ khác (cài lại): bỏ bản ở mức user rồi thêm lại.
        claude(&["mcp", "remove", "--scope", "user", "aiguard"])?;
    }
    let add = claude(&[
        "mcp", "add", "--scope", "user", "aiguard", "--", prog, "serve",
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
        "đăng ký MCP server aiguard mức user ({prog} serve)"
    ));
    Ok(())
}

fn remove_mcp(log: &mut Vec<String>) -> Result<()> {
    match claude(&["mcp", "remove", "--scope", "user", "aiguard"])? {
        None => log.push(
            "không thấy lệnh `claude`: tự chạy `claude mcp remove --scope user aiguard`".into(),
        ),
        Some(o) if o.status.success() => log.push("bỏ MCP server aiguard (mức user)".into()),
        Some(_) => log.push("MCP server aiguard mức user chưa đăng ký".into()),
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
                log.push(format!("bỏ hook aiguard khỏi {}", settings_path.display()));
            }
        }
        return Ok(log);
    }
    if opts.mcp {
        setup_mcp(&prog, opts.refresh, &mut log)?;
        let claude_json = home()?.join(".claude.json");
        if claude_json.is_file() {
            log.extend(legacy_codeguard(&read_json(&claude_json)?));
        }
    }
    if opts.hooks {
        let mut s = read_json(&settings_path)?;
        if opts.refresh && !has_aiguard_hooks(&s) {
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
            "hook aiguard đã có, giữ nguyên".into()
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

/// Đăng ký MCP tên `codeguard` còn trong `~/.claude.json` (mức user và từng dự án): có thể là bản cũ
/// của aiguard (trước khi đổi tên) hoặc codeguard của KirsiYin (công cụ khác, dự án khác có thể đang
/// dùng). Không tự gỡ, chỉ liệt kê kèm lệnh gỡ để người dùng quyết định.
fn legacy_codeguard(claude_json: &serde_json::Value) -> Vec<String> {
    let mut found = Vec::new();
    let describe = |v: &serde_json::Value| {
        v.get("command")
            .and_then(|c| c.as_str())
            .unwrap_or("?")
            .to_string()
    };
    if let Some(v) = claude_json.pointer("/mcpServers/codeguard") {
        found.push(format!(
            "mức user ({}): `claude mcp remove codeguard -s user`",
            describe(v)
        ));
    }
    if let Some(projects) = claude_json.get("projects").and_then(|p| p.as_object()) {
        for (dir, p) in projects {
            if let Some(v) = p.pointer("/mcpServers/codeguard") {
                found.push(format!(
                    "dự án {dir} ({}): trong thư mục đó chạy `claude mcp remove codeguard -s local`",
                    describe(v)
                ));
            }
        }
    }
    if found.is_empty() {
        return found;
    }
    let mut out = vec![format!(
        "còn {} đăng ký MCP `codeguard`. Nếu là bản cũ của aiguard (trước khi đổi tên) thì gỡ để Claude không dùng hai công cụ song song; nếu là codeguard của KirsiYin mà dự án đó đang dùng thì giữ:",
        found.len()
    )];
    out.extend(found.into_iter().map(|f| format!("  {f}")));
    out
}

#[cfg(test)]
mod legacy_tests {
    use super::*;

    #[test]
    fn liet_ke_codeguard_cu() {
        let v = serde_json::json!({
            "mcpServers": {"codeguard": {"command": "/u/.local/bin/codeguard"}, "aiguard": {}},
            "projects": {"/w/usedcar": {"mcpServers": {"codeguard": {"command": "codeguard"}}}, "/w/x": {}}
        });
        let out = legacy_codeguard(&v);
        assert_eq!(out.len(), 3, "{out:?}");
        assert!(out[1].contains("-s user") && out[2].contains("/w/usedcar"));
        assert!(legacy_codeguard(&serde_json::json!({"mcpServers": {"aiguard": {}}})).is_empty());
    }
}
