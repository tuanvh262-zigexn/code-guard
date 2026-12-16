//! Hook cho Claude Code: PreToolUse, PostToolUse, Stop. Đọc JSON từ stdin, in JSON quyết định ra stdout.

use crate::bash::Guard;
use crate::engine::Engine;
use crate::finding::{Finding, Severity, has_errors, subtract};
use crate::rule::Stage;
use crate::{git, lang, report};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Event {
    PreToolUse,
    PostToolUse,
    Stop,
}

const FILE_TOOLS: &[&str] = &["Write", "Edit", "MultiEdit", "NotebookEdit"];

/// Gốc repo theo `cwd` của phiên Claude Code.
pub fn root_from_input(input: &Value) -> PathBuf {
    let cwd = input
        .get("cwd")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .filter(|p| p.is_dir());
    let cwd =
        cwd.unwrap_or_else(|| std::env::current_dir().expect("không đọc được thư mục hiện tại"));
    git::toplevel(&cwd).unwrap_or(cwd)
}

/// Chạy một hook; trả về nội dung in ra stdout (rỗng = cho qua, không ý kiến).
pub fn run(event: Event, input: &Value) -> Result<String> {
    let root = root_from_input(input);
    let engine = Engine::load(&root).context("nạp cấu hình codeguard")?;
    let out = match event {
        Event::PreToolUse => pre_tool_use(&engine, input)?,
        Event::PostToolUse => post_tool_use(&engine, input)?,
        Event::Stop => stop(&engine, input)?,
    };
    Ok(out.map(|v| v.to_string()).unwrap_or_default())
}

fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn target_file(input: &Value) -> Option<&str> {
    let ti = input.get("tool_input")?;
    ti.get("file_path")
        .or_else(|| ti.get("notebook_path"))
        .and_then(Value::as_str)
}

fn deny(reason: String) -> Option<Value> {
    Some(json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }))
}

fn pre_tool_use(engine: &Engine, input: &Value) -> Result<Option<Value>> {
    let tool = str_field(input, "tool_name");
    let ti = input.get("tool_input").cloned().unwrap_or(Value::Null);
    if tool == "Bash" {
        let protected = |p: &str| engine.is_protected(p);
        let guard = Guard::new(&engine.cfg.bash_guard, &engine.root, &protected);
        return Ok(guard
            .check(str_field(&ti, "command"))?
            .and_then(|v| deny(format!("[codeguard {}] {}", v.id, v.reason))));
    }
    if !FILE_TOOLS.contains(&tool) {
        return Ok(None);
    }
    let Some(path) = target_file(input) else {
        return Ok(None);
    };
    let Some(rel) = engine.relative(path) else {
        return Ok(None);
    };
    if engine.is_protected(&rel) {
        return Ok(deny(format!(
            "[codeguard guard.protected-path] `{rel}` là file được bảo vệ (cấu hình guard / hook). Chỉ người dùng được sửa; hãy đưa nội dung cần đổi để họ tự sửa."
        )));
    }
    // Cặp (cũ, mới) của phần AI định ghi.
    let pairs: Vec<(String, String)> = match tool {
        "Write" => vec![(
            engine.read_source(&rel).unwrap_or_default(),
            str_field(&ti, "content").to_string(),
        )],
        "Edit" => vec![(
            str_field(&ti, "old_string").to_string(),
            str_field(&ti, "new_string").to_string(),
        )],
        "MultiEdit" => ti
            .get("edits")
            .and_then(Value::as_array)
            .map(|es| {
                es.iter()
                    .map(|e| {
                        (
                            str_field(e, "old_string").to_string(),
                            str_field(e, "new_string").to_string(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default(),
        _ => vec![(String::new(), str_field(&ti, "new_source").to_string())],
    };
    if tool == "Edit" || tool == "MultiEdit" {
        if let Some(lang) = lang::detect(&rel) {
            if pairs
                .iter()
                .any(|(old, new)| replaces_code_with_comment(lang, old, new))
            {
                return Ok(deny(format!(
                    "[codeguard ai.code-replaced-by-comment] Sửa `{rel}` thay code thật bằng comment. Giữ nguyên code không liên quan, chỉ sửa đúng đoạn cần đổi."
                )));
            }
        }
    }
    let mut added = Vec::new();
    for (old, new) in &pairs {
        let now = engine.scan_text(&rel, new, Stage::Edit);
        added.extend(subtract(now, &engine.scan_text(&rel, old, Stage::Edit)));
    }
    let errors: Vec<Finding> = added
        .into_iter()
        .filter(|f| f.severity == Severity::Error)
        .collect();
    if errors.is_empty() {
        return Ok(None);
    }
    Ok(deny(format!(
        "codeguard chặn: đoạn sửa `{rel}` thêm {} vi phạm. Sửa code theo gợi ý, không thêm comment tắt luật.\n{}",
        errors.len(),
        report::for_agent(&errors)
    )))
}

/// Edit thay đoạn có code bằng đoạn chỉ toàn comment (AI lược code, chỉ để lại ghi chú).
fn replaces_code_with_comment(lang: &lang::Language, old: &str, new: &str) -> bool {
    if lang.line_comments.is_empty() {
        return false;
    }
    let code_lines = |s: &str| {
        s.lines()
            .filter(|l| !l.trim().is_empty() && !lang.is_comment_line(l))
            .count()
    };
    let old_code = code_lines(old);
    let new_nonblank = new.lines().filter(|l| !l.trim().is_empty()).count();
    old_code >= 3 && new_nonblank > 0 && code_lines(new) == 0
}

fn post_tool_use(engine: &Engine, input: &Value) -> Result<Option<Value>> {
    if !FILE_TOOLS.contains(&str_field(input, "tool_name")) {
        return Ok(None);
    }
    let Some(rel) = target_file(input).and_then(|p| engine.relative(p)) else {
        return Ok(None);
    };
    let Some(text) = engine.read_source(&rel) else {
        return Ok(None);
    };
    let new = engine.delta(
        &rel,
        &text,
        git::head_content(&engine.root, &rel).as_deref(),
        Stage::Session,
    );
    if new.is_empty() {
        return Ok(None);
    }
    if has_errors(&new) {
        return Ok(Some(json!({
            "decision": "block",
            "reason": format!("codeguard: `{rel}` có {} vi phạm mới. Sửa ngay:\n{}", new.len(), report::for_agent(&new)),
        })));
    }
    Ok(Some(json!({
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": format!("codeguard cảnh báo trong `{rel}`:\n{}", report::for_agent(&new)),
        }
    })))
}

fn stop(engine: &Engine, input: &Value) -> Result<Option<Value>> {
    let errors: Vec<Finding> = engine
        .check_changed(Stage::Session)?
        .into_iter()
        .filter(|f| f.severity == Severity::Error)
        .collect();
    if errors.is_empty() {
        return Ok(None);
    }
    // Đã bị chặn một lần mà vẫn còn lỗi: cho dừng để tránh vòng lặp, báo cho người dùng.
    if input.get("stop_hook_active").and_then(Value::as_bool) == Some(true) {
        return Ok(Some(json!({
            "systemMessage": format!("codeguard: còn {} vi phạm chưa sửa trong file đã đổi. Chạy `codeguard check` để xem.", errors.len()),
        })));
    }
    Ok(Some(json!({
        "decision": "block",
        "reason": format!("codeguard: còn {} vi phạm mới trong các file đã đổi. Sửa trước khi kết thúc:\n{}", errors.len(), report::for_agent(&errors)),
    })))
}

/// Dùng cho test: chạy hook với root cố định.
#[cfg(test)]
fn run_at(root: &std::path::Path, event: Event, mut input: Value) -> String {
    input["cwd"] = json!(root.to_string_lossy());
    run(event, &input).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn repo() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .arg("-C")
                    .arg(d.path())
                    .args(args)
                    .output()
                    .unwrap()
                    .status
                    .success()
            )
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "t@t"]);
        git(&["config", "user.name", "t"]);
        std::fs::create_dir_all(d.path().join("app")).unwrap();
        std::fs::write(
            d.path().join("app/a.rb"),
            "def f\n  x = g rescue nil\nend\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-qm", "init"]);
        d
    }

    #[test]
    fn pre_chan_vi_pham_moi_cho_qua_no_cu() {
        let d = repo();
        let path = d.path().join("app/a.rb");
        let edit = |old: &str, new: &str| {
            run_at(
                d.path(),
                Event::PreToolUse,
                json!({"tool_name": "Edit", "tool_input": {"file_path": path, "old_string": old, "new_string": new}}),
            )
        };
        // Sửa dòng cạnh nợ cũ: cho qua.
        assert_eq!(
            edit("def f\n  x = g rescue nil", "def f(a)\n  x = g rescue nil"),
            ""
        );
        // Thêm rescue nil mới: chặn.
        let out = edit("end", "  y = h rescue nil\nend");
        assert!(
            out.contains("\"deny\"") && out.contains("ruby.rescue-nil"),
            "{out}"
        );
    }

    #[test]
    fn pre_chan_file_bao_ve_va_lenh_nguy_hiem() {
        let d = repo();
        let out = run_at(
            d.path(),
            Event::PreToolUse,
            json!({"tool_name": "Write", "tool_input": {"file_path": d.path().join(".codeguard.yml"), "content": "x"}}),
        );
        assert!(out.contains("guard.protected-path"));
        let out = run_at(
            d.path(),
            Event::PreToolUse,
            json!({"tool_name": "Bash", "tool_input": {"command": "git reset --hard"}}),
        );
        assert!(out.contains("git.reset-hard"));
        let out = run_at(
            d.path(),
            Event::PreToolUse,
            json!({"tool_name": "Bash", "tool_input": {"command": "cargo test"}}),
        );
        assert_eq!(out, "");
    }

    #[test]
    fn pre_chan_thay_code_bang_comment() {
        let d = repo();
        let out = run_at(
            d.path(),
            Event::PreToolUse,
            json!({"tool_name": "Edit", "tool_input": {"file_path": d.path().join("app/a.rb"), "old_string": "a = 1\nb = 2\nc = 3\n", "new_string": "# giữ nguyên\n"}}),
        );
        assert!(out.contains("ai.code-replaced-by-comment"), "{out}");
    }

    #[test]
    fn post_va_stop_khong_lap_vo_han() {
        let d = repo();
        std::fs::write(d.path().join("app/b.rb"), "binding.pry\n").unwrap();
        let out = run_at(
            d.path(),
            Event::PostToolUse,
            json!({"tool_name": "Write", "tool_input": {"file_path": d.path().join("app/b.rb")}}),
        );
        assert!(out.contains("\"block\"") && out.contains("ruby.debugger"));
        let out = run_at(d.path(), Event::Stop, json!({"stop_hook_active": false}));
        assert!(out.contains("\"block\""));
        let out = run_at(d.path(), Event::Stop, json!({"stop_hook_active": true}));
        assert!(out.contains("systemMessage") && !out.contains("\"block\""));
        // File cũ không đổi thì nợ cũ không bị nhắc.
        std::fs::remove_file(d.path().join("app/b.rb")).unwrap();
        assert_eq!(run_at(d.path(), Event::Stop, json!({})), "");
    }
}
