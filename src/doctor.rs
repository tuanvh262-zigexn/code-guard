//! `aiguard doctor`: kiểm cài đặt trên máy và repo hiện tại, in từng mục OK / LỖI / CẢNH BÁO.

use crate::engine::Engine;
use crate::init::{HOOKS, PRE_MATCHER, read_json};
use anyhow::Result;
use serde_json::Value;
use std::path::{Path, PathBuf};

struct Report {
    lines: Vec<String>,
    ok: bool,
}

impl Report {
    fn pass(&mut self, s: impl Into<String>) {
        self.lines.push(format!("OK        {}", s.into()));
    }
    fn fail(&mut self, s: impl Into<String>) {
        self.ok = false;
        self.lines.push(format!("LỖI       {}", s.into()));
    }
    fn warn(&mut self, s: impl Into<String>) {
        self.lines.push(format!("CẢNH BÁO  {}", s.into()));
    }
}

/// Chạy mọi mục kiểm; trả về báo cáo và có đạt hết các mục bắt buộc không.
pub fn run() -> Result<(String, bool)> {
    let mut r = Report {
        lines: Vec::new(),
        ok: true,
    };
    let cwd = std::env::current_dir()?;
    let exe = std::env::current_exe()?;
    r.pass(format!(
        "aiguard {} tại {}",
        env!("CARGO_PKG_VERSION"),
        exe.display()
    ));
    let root = crate::git::toplevel(&cwd)?;
    check_hooks(&mut r, &settings_files(root.as_deref()));
    if crate::hook::mcp_registered(&cwd) {
        r.pass("MCP server `aiguard` đã đăng ký");
    } else {
        r.fail("chưa đăng ký MCP server `aiguard`: chạy `aiguard setup`");
    }
    let base = root.clone().unwrap_or_else(|| cwd.clone());
    match Engine::load(&base) {
        Ok(engine) => {
            r.pass(format!("đọc được cấu hình ở {}", base.display()));
            self_test(&mut r, &engine, &cwd);
        }
        Err(e) => r.fail(format!("cấu hình lỗi ở {}: {e:#}", base.display())),
    }
    let mut out = r.lines.join("\n");
    out.push('\n');
    Ok((out, r.ok))
}

/// File settings của Claude Code mà hook có thể nằm trong: mức user và mức repo.
fn settings_files(root: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        let dir = PathBuf::from(home).join(".claude");
        out.push(dir.join("settings.json"));
        out.push(dir.join("settings.local.json"));
    }
    if let Some(root) = root {
        out.push(root.join(".claude/settings.json"));
        out.push(root.join(".claude/settings.local.json"));
    }
    out
}

/// Hook aiguard theo sự kiện: (file, matcher) của từng chỗ đăng ký.
fn aiguard_hooks(settings: &Value) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let Some(events) = settings.get("hooks").and_then(Value::as_object) else {
        return out;
    };
    for (event, groups) in events {
        for g in groups.as_array().into_iter().flatten() {
            let ours = g
                .get("hooks")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .any(|h| {
                    h.get("command")
                        .and_then(Value::as_str)
                        .is_some_and(|c| c.contains("aiguard") && c.contains(" hook "))
                });
            if ours {
                let m = g.get("matcher").and_then(Value::as_str).map(String::from);
                out.push((event.clone(), m));
            }
        }
    }
    out
}

fn check_hooks(r: &mut Report, files: &[PathBuf]) {
    // sự kiện -> các file có đăng ký
    let mut seen: Vec<(String, Option<String>, PathBuf)> = Vec::new();
    for f in files.iter().filter(|f| f.is_file()) {
        match read_json(f) {
            Ok(s) => {
                for (event, m) in aiguard_hooks(&s) {
                    seen.push((event, m, f.clone()));
                }
            }
            Err(e) => r.fail(format!("không đọc được {}: {e:#}", f.display())),
        }
    }
    for (event, matcher, _) in HOOKS {
        let found: Vec<_> = seen.iter().filter(|(e, _, _)| e == event).collect();
        match found.len() {
            0 => {
                r.fail(format!("thiếu hook {event}: chạy `aiguard setup`"));
                continue;
            }
            1 => {}
            n => r.warn(format!(
                "hook {event} đăng ký {n} lần ({}): mỗi lệnh bị kiểm {n} lần, xoá bớt",
                found
                    .iter()
                    .map(|(_, _, f)| f.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
        if let Some(want) = matcher {
            let bad: Vec<_> = found
                .iter()
                .filter(|(_, m, _)| m.as_deref() != Some(*want))
                .collect();
            if bad.is_empty() {
                r.pass(format!("hook {event} ({want})"));
            } else {
                r.fail(format!(
                    "hook {event} ở {} bắt thiếu tool (cần `{want}`): chạy `aiguard setup`",
                    bad[0].2.display()
                ));
            }
        } else {
            r.pass(format!("hook {event}"));
        }
    }
    if !PRE_MATCHER.contains("Bash") {
        r.fail("PRE_MATCHER thiếu Bash");
    }
}

/// Guard phải chặn lệnh phá huỷ và cho qua lệnh dọn dẹp thường.
fn self_test(r: &mut Report, engine: &Engine, cwd: &Path) {
    if !engine.cfg.bash_guard.enabled {
        r.warn("bash_guard.enabled = false: bỏ qua tự kiểm guard (lệnh shell không được kiểm)");
        return;
    }
    let cases: [(&str, bool); 3] = [
        ("git reset --hard", true),
        ("rm -rf /", true),
        ("rm -rf ./node_modules", false),
    ];
    for (cmd, must_block) in cases {
        let v = crate::hook::check_command(engine, cwd, cmd);
        let blocked = v.as_ref().is_some_and(|v| !v.ask);
        if blocked == must_block {
            r.pass(format!(
                "guard {} `{cmd}`",
                if must_block { "chặn" } else { "cho qua" }
            ));
        } else {
            r.fail(format!(
                "guard {} `{cmd}` (kết quả: {})",
                if must_block {
                    "KHÔNG chặn"
                } else {
                    "chặn nhầm"
                },
                v.map(|v| v.id).unwrap_or_else(|| "cho qua".into())
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tim_hook_aiguard_trong_settings() {
        let s = json!({"hooks": {
            "PreToolUse": [
                {"matcher": "Bash", "hooks": [{"type": "command", "command": "other"}]},
                {"matcher": PRE_MATCHER, "hooks": [{"type": "command", "command": "/x/aiguard hook pre-tool-use"}]}
            ],
            "Stop": [{"hooks": [{"type": "command", "command": "aiguard hook stop"}]}]
        }});
        let mut h = aiguard_hooks(&s);
        h.sort();
        assert_eq!(
            h,
            vec![
                ("PreToolUse".into(), Some(PRE_MATCHER.into())),
                ("Stop".into(), None)
            ]
        );
    }
}
