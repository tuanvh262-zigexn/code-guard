//! Hook cho Claude Code: PreToolUse, PostToolUse, Stop. Đọc JSON từ stdin, in JSON quyết định ra stdout.
//!
//! Gốc repo lấy theo file đang sửa (không theo `cwd`), để Claude chạy từ thư mục cha của nhiều repo
//! (monorepo dạng thư mục) vẫn áp đúng cấu hình của repo chứa file.

use crate::bash::Guard;
use crate::config::CONFIG_FILE;
use crate::engine::{Engine, Source, resolve};
use crate::finding::{Finding, Severity, has_errors};
use crate::review::Hit;
use crate::rule::Stage;
use crate::{git, lang, report};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Event {
    SessionStart,
    PreToolUse,
    PostToolUse,
    Stop,
}

/// Hướng dẫn bắt buộc cho AI: nạp vào đầu mỗi phiên (hook SessionStart) và gửi kèm MCP server
/// (`instructions`). Claude Code cắt hướng dẫn MCP ở 4.096 ký tự: giữ ngắn.
pub const GUIDANCE: &str = "aiguard đang bật trên máy này (lớp chắn cho code AI viết). BẮT BUỘC:
1. Trước khi TẠO file mới: gọi MCP `aiguard_context` với `path` của file đó (luật, file mẫu, file cùng vai trò, quy ước tên file / class / chỗ đặt test, code có sẵn liên quan) và làm theo. Trước khi sửa một file code: gọi `aiguard_rules` với `path` đó, viết theo các luật trả về (lần gọi sau trong phiên chỉ trả luật mới; luật đã nhận vẫn áp dụng).
2. Trước khi viết một helper / component / composable / service / hàm / class / hằng mới: gọi `aiguard_find_reuse` với tên hoặc vài từ tiếng Anh của thứ cần. Có sẵn thì dùng lại (đọc bằng `aiguard_read_symbol`), không viết bản trùng.
3. Tìm hiểu code: dùng `aiguard_outline` (mục lục file / thư mục kèm số dòng) và `aiguard_search` trước, rồi đọc đúng đoạn cần bằng `aiguard_read_symbol` hoặc Read có `offset` / `limit`. Không Read nguyên một file code lớn (hook sẽ chặn). Trước khi đổi tên, đổi chữ ký / tham số, xoá hay đổi hành vi một hàm / class / hằng: gọi `aiguard_references` với tên đó (chỗ dùng theo AST, không tính comment / chuỗi) và sửa đủ mọi chỗ gọi. Sửa trong hàm đã phức tạp (`aiguard_complexity`) thì tách hàm thay vì thêm nhánh.
4. Trước khi báo xong: gọi `aiguard_check_changes` và `aiguard_review`; sửa hết lỗi, trả lời từng câu review bằng cách đọc code thật.
5. Bị aiguard chặn thì sửa code theo gợi ý. Không thêm `aiguard-allow`, không sửa `.aiguard.yml` / hook / cấu hình Claude Code để né.
Claude chạy ở thư mục cha của nhiều repo: truyền `repo` (một đường dẫn trong repo) cho `aiguard_check_changes` / `aiguard_review`.";

const FILE_TOOLS: &[&str] = &["Write", "Edit", "MultiEdit", "NotebookEdit"];

fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn target_file(input: &Value) -> Option<&str> {
    let ti = input.get("tool_input")?;
    ti.get("file_path")
        .or_else(|| ti.get("notebook_path"))
        .and_then(Value::as_str)
}

/// Thư mục làm việc của phiên Claude Code.
fn cwd_of(input: &Value) -> Result<PathBuf> {
    match input.get("cwd").and_then(Value::as_str) {
        Some(c) if Path::new(c).is_dir() => Ok(resolve(Path::new(c))),
        Some(c) => anyhow::bail!("cwd `{c}` trong input của hook không phải thư mục"),
        None => Ok(resolve(&std::env::current_dir()?)),
    }
}

/// Gốc repo chứa `path` (file có thể chưa tồn tại); ngoài mọi repo git thì `None`.
fn repo_of(path: &Path) -> Result<Option<PathBuf>> {
    let mut dir = path.parent();
    while let Some(d) = dir {
        if d.is_dir() {
            return git::toplevel(d);
        }
        dir = d.parent();
    }
    Ok(None)
}

/// Chạy một hook; trả về nội dung in ra stdout (rỗng = cho qua, không ý kiến).
pub fn run(event: Event, input: &Value) -> Result<String> {
    let cwd = cwd_of(input)?;
    let cwd_root = git::toplevel(&cwd)?.unwrap_or_else(|| cwd.clone());
    let tool = str_field(input, "tool_name");
    let file = target_file(input).filter(|_| FILE_TOOLS.contains(&tool));
    let out = match (event, file) {
        (Event::SessionStart, _) => session_start(&cwd, input),
        (Event::PreToolUse, None) if tool == "Read" => pre_read(input, &cwd)?,
        (Event::PreToolUse, None) if tool == "Grep" => pre_grep(input, &cwd)?,
        (Event::PreToolUse, None) if tool.starts_with("mcp__aiguard__") => {
            track_mcp(input, &cwd, tool)?;
            None
        }
        (Event::Stop, _) => match stop(&cwd, input) {
            Ok(v) => v,
            // Lỗi khi kiểm (git hỏng...) không được thành "không có vi phạm": chặn một lần để AI
            // thấy lỗi; lần sau (stop_hook_active) cho dừng và báo người dùng, tránh lặp vô hạn.
            Err(e) => {
                let msg = format!("aiguard không kiểm được thay đổi: {e:#}");
                if input.get("stop_hook_active").and_then(Value::as_bool) == Some(true) {
                    Some(json!({ "systemMessage": msg }))
                } else {
                    Some(json!({ "decision": "block", "reason": msg }))
                }
            }
        },
        (_, Some(raw)) => {
            let abs = resolve(&cwd.join(crate::engine::expand_home(raw)));
            let root = repo_of(&abs)?.unwrap_or(cwd_root);
            let engine = Engine::load(&root).context("nạp cấu hình aiguard")?;
            match event {
                Event::PreToolUse => pre_file(&engine, input, tool, &abs)?,
                _ => {
                    // Nhớ file phiên đã ghi để hook Stop chỉ kiểm phần của phiên này.
                    if !str_field(input, "session_id").is_empty() {
                        let session = session_of(input)?;
                        session.record_written(std::slice::from_ref(&abs))?;
                        if engine
                            .relative(&abs.to_string_lossy())
                            .is_some_and(|r| is_source(&r))
                        {
                            session.stamp("write")?;
                        }
                    }
                    post_file(&engine, &abs)?
                }
            }
        }
        // Monitor chạy lệnh shell như Bash (theo dõi nền): cùng một lớp kiểm.
        (Event::PreToolUse, None) if tool == "Bash" || tool == "Monitor" => {
            let engine = Engine::load(&cwd_root).context("nạp cấu hình aiguard")?;
            match pre_bash(&engine, input, &cwd) {
                Some(denied) => Some(denied),
                None if tool == "Bash" => {
                    note_test_run(&engine, input)?;
                    mark_bash_start(input, &cwd)
                }
                None => None,
            }
        }
        (Event::PostToolUse, None) if tool == "Bash" => post_bash(input, &cwd)?,
        _ => None,
    };
    let out = match (event, out) {
        (Event::PreToolUse, Some(v)) => Some(finalize_pre(input, &cwd, tool, v)?),
        (_, out) => out,
    };
    Ok(out.map(|v| v.to_string()).unwrap_or_default())
}

/// File code (không phải test) mà sửa xong nên chạy lại test.
fn is_source(rel: &str) -> bool {
    crate::reuse::indexable(rel) && !crate::reuse::is_test_path(rel)
}

/// Câu nhắc thêm vào mọi lần chặn của guard: AI hay viết lại lệnh cho lọt thay vì dừng.
const NO_BYPASS: &str = "Không viết lại / bọc / tách lệnh (script, ssh, docker, biến, code inline...) để lách guard. Không có cách an toàn thì dừng và hỏi người dùng.";

/// Hoàn thiện quyết định PreToolUse: ghi nhật ký; chế độ không hỏi (`bypassPermissions` /
/// `dontAsk`) thì câu hỏi thành chặn (không ai trả lời "ask"); lần chặn thêm câu nhắc không lách,
/// và từ lần thứ 3 cùng luật trong phiên thì yêu cầu dừng hẳn.
fn finalize_pre(input: &Value, cwd: &Path, tool: &str, mut v: Value) -> Result<Value> {
    let Some(out) = v.get_mut("hookSpecificOutput") else {
        return Ok(v);
    };
    let Some(decision) = out
        .get("permissionDecision")
        .and_then(Value::as_str)
        .map(String::from)
    else {
        return Ok(v);
    };
    let reason = str_field(out, "permissionDecisionReason").to_string();
    let rule = rule_of(&reason);
    let mode = str_field(input, "permission_mode");
    let mut decision = decision;
    let mut reason = reason;
    if decision == "ask" && matches!(mode, "bypassPermissions" | "dontAsk") {
        decision = "deny".into();
        reason = format!(
            "{reason}\n(Phiên đang ở chế độ `{mode}` nên không có ai trả lời câu hỏi: chặn. Báo người dùng để họ tự chạy nếu cần.)"
        );
    }
    if decision == "deny" {
        let session_id = str_field(input, "session_id");
        let n = if session_id.is_empty() {
            1
        } else {
            session_of(input)?.count_deny(&rule)?
        };
        reason = if n >= 3 {
            format!(
                "[aiguard: luật `{rule}` đã chặn {n} lần trong phiên này. DỪNG thử tiếp: báo người dùng việc cần làm và lý do bị chặn, chờ họ quyết.]\n{reason}"
            )
        } else {
            format!("{reason}\n{NO_BYPASS}")
        };
    }
    crate::decision::log(&crate::decision::Entry {
        tool,
        rule: &rule,
        decision: &decision,
        cwd,
        detail: &decision_detail(input, tool),
    });
    out["permissionDecision"] = json!(decision);
    out["permissionDecisionReason"] = json!(reason);
    Ok(v)
}

/// Id luật trong lý do `[aiguard <id>] ...`; không có thì `aiguard`.
fn rule_of(reason: &str) -> String {
    reason
        .strip_prefix("[aiguard ")
        .and_then(|r| r.split_once(']'))
        .map(|(id, _)| id.to_string())
        .filter(|id| !id.contains(' '))
        .unwrap_or_else(|| "aiguard".into())
}

/// Lệnh / file của lần gọi tool, để ghi nhật ký.
fn decision_detail(input: &Value, tool: &str) -> String {
    let ti = input.get("tool_input").cloned().unwrap_or(Value::Null);
    match tool {
        "Bash" | "Monitor" => str_field(&ti, "command").to_string(),
        "Grep" => format!("{} {}", str_field(&ti, "pattern"), str_field(&ti, "path")),
        _ => target_file(input).unwrap_or_default().to_string(),
    }
}

/// Lệnh Bash là lệnh chạy test (mặc định + `test_commands` của dự án): ghi mốc để hook Stop biết
/// code có được sửa sau lần test cuối không.
fn note_test_run(engine: &Engine, input: &Value) -> Result<()> {
    if str_field(input, "session_id").is_empty() {
        return Ok(());
    }
    let cmd = input
        .get("tool_input")
        .map(|t| str_field(t, "command"))
        .unwrap_or("");
    let mut hit = false;
    for p in crate::config::DEFAULT_TEST_COMMANDS
        .iter()
        .copied()
        .chain(engine.cfg.test_commands.iter().map(String::as_str))
    {
        let re = regex::Regex::new(p).with_context(|| format!("test_commands sai: {p}"))?;
        if re.is_match(cmd) {
            hit = true;
            break;
        }
    }
    if hit {
        session_of(input)?.stamp("test")?;
    }
    Ok(())
}

/// Gọi tool MCP của aiguard: nhớ đường dẫn đã lấy ngữ cảnh (`aiguard_context`) để không nhắc lại
/// khi tạo file đó.
fn track_mcp(input: &Value, cwd: &Path, tool: &str) -> Result<()> {
    if !tool.ends_with("aiguard_context") || str_field(input, "session_id").is_empty() {
        return Ok(());
    }
    let raw = input
        .get("tool_input")
        .map(|t| str_field(t, "path"))
        .unwrap_or("");
    if raw.is_empty() {
        return Ok(());
    }
    let abs = resolve(&cwd.join(crate::engine::expand_home(raw)));
    session_of(input)?.record_context(&abs)
}

fn session_start(cwd: &Path, input: &Value) -> Option<Value> {
    // MCP server `aiguard` đã gửi GUIDANCE trong phần hướng dẫn của nó: không nạp lại lần nữa.
    let mut context = if mcp_registered(cwd) {
        "aiguard đang bật: làm theo hướng dẫn BẮT BUỘC của MCP server `aiguard` (luật, tìm code dùng lại, kiểm tra trước khi báo xong).".to_string()
    } else {
        GUIDANCE.to_string()
    };
    // Sau khi nén ngữ cảnh, luật đã nhận qua `aiguard_rules` bị tóm tắt mất.
    if str_field(input, "source") == "compact" {
        context.push_str("\n\nNgữ cảnh vừa được nén: luật aiguard đã nhận trước đó có thể đã mất. Trước khi sửa file code tiếp, gọi lại `aiguard_rules` với `path` đó và `full: true`.");
    }
    if let Some(n) = crate::update::notice() {
        context.push_str("\n\n");
        context.push_str(&n);
    }
    let weakened = weakened_config(cwd);
    let mut out = json!({
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": context,
        }
    });
    if !weakened.is_empty() {
        let msg = format!(
            "aiguard: `.aiguard.yml` đang nới lớp chắn mặc định: {}. Kiểm tra lại nếu không phải bạn chủ ý.",
            weakened.join("; ")
        );
        out["systemMessage"] = json!(msg);
        out["hookSpecificOutput"]["additionalContext"] = json!(format!("{context}\n\n{msg}"));
    }
    Some(out)
}

/// Những chỗ cấu hình của repo tắt / thu hẹp lớp chắn lõi. Không đọc được cấu hình thì báo luôn.
fn weakened_config(cwd: &Path) -> Vec<String> {
    let root = git::toplevel(cwd).ok().flatten();
    let Some(root) = root else {
        return Vec::new();
    };
    let cfg = match crate::config::Config::load(&root) {
        Ok(c) => c,
        Err(e) => return vec![format!("không đọc được cấu hình ({e:#}), guard sẽ báo lỗi")],
    };
    let def = crate::config::Config::default();
    let mut out = Vec::new();
    if !cfg.bash_guard.enabled {
        out.push("bash_guard.enabled = false (không kiểm lệnh shell)".into());
    }
    let removed: Vec<&String> = def
        .protected_paths
        .iter()
        .filter(|p| !cfg.protected_paths.contains(p))
        .collect();
    if !removed.is_empty() {
        out.push(format!(
            "bỏ file bảo vệ mặc định {}",
            removed
                .iter()
                .map(|p| format!("`{p}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !cfg.bash_guard.allow.is_empty() {
        out.push(format!(
            "bash_guard.allow cho qua {} mẫu lệnh",
            cfg.bash_guard.allow.len()
        ));
    }
    out
}

/// MCP server `aiguard` có đăng ký cho thư mục này không: mức user / dự án trong `~/.claude.json`,
/// hoặc `.mcp.json` ở thư mục này / thư mục cha. Đọc không được thì coi như chưa (nạp đủ hướng dẫn).
pub(crate) fn mcp_registered(cwd: &Path) -> bool {
    let has = |v: &Value| v.pointer("/mcpServers/aiguard").is_some();
    let read = |p: &Path| crate::init::read_json(p).unwrap_or(Value::Null);
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        let user = read(&Path::new(&home).join(".claude.json"));
        if has(&user) {
            return true;
        }
        if let Some(projects) = user.get("projects").and_then(Value::as_object)
            && cwd
                .ancestors()
                .any(|d| projects.get(&*d.to_string_lossy()).is_some_and(has))
        {
            return true;
        }
    }
    cwd.ancestors().any(|d| has(&read(&d.join(".mcp.json"))))
}

/// Read: file bí mật thì chặn (lỗi cấu hình cũng chặn); file code lớn thì chỉ cách đọc từng đoạn.
fn pre_read(input: &Value, cwd: &Path) -> Result<Option<Value>> {
    let Some(ti) = input.get("tool_input") else {
        return Ok(None);
    };
    let Some(raw) = ti.get("file_path").and_then(Value::as_str) else {
        return Ok(None);
    };
    let abs = resolve(&cwd.join(crate::engine::expand_home(raw)));
    // Bí mật là lớp bảo mật: không nạp được cấu hình thì lỗi (hook chặn), không cho đọc.
    let root = repo_of(&abs)?.unwrap_or_else(|| cwd.to_path_buf());
    let engine = Engine::load(&root).context("nạp cấu hình aiguard")?;
    if engine.is_sensitive_at(&abs.to_string_lossy(), cwd) {
        return Ok(deny(secret_read_msg(raw)));
    }
    Ok(large_read(ti, raw, &abs, engine.cfg.read_outline_lines))
}

fn secret_read_msg(raw: &str) -> String {
    format!(
        "[aiguard secret.read] `{raw}` là file chứa bí mật (.env / khoá / credentials): AI không đọc nội dung. Cần biết có biến / khoá nào thì xem file mẫu (.env.example), `grep -c` / `grep -l`, hoặc hỏi người dùng tên biến."
    )
}

/// Read nguyên một file code lớn (không `offset` / `limit`) thì chặn, chỉ cách xem outline rồi đọc
/// đúng đoạn cần. Để tiết kiệm token, không phải lớp bảo mật: không đọc được file thì cho đọc.
fn large_read(ti: &Value, raw: &str, abs: &Path, limit: usize) -> Option<Value> {
    if ti.get("offset").is_some_and(|v| !v.is_null())
        || ti.get("limit").is_some_and(|v| !v.is_null())
        || limit == 0
    {
        return None;
    }
    let lang = lang::detect(&abs.to_string_lossy())?;
    if lang.symbols.is_empty() {
        return None;
    }
    let bytes = std::fs::read(abs).ok()?;
    let lines = bytecount_lines(&bytes);
    if lines <= limit {
        return None;
    }
    deny(format!(
        "[aiguard read.large-file] `{raw}` có {lines} dòng. Đừng đọc cả file: gọi MCP `aiguard_outline` với path này để thấy class / hàm kèm số dòng, rồi Read với `offset` / `limit` quanh đoạn cần (hoặc `aiguard_read_symbol`). Cần cả file thì Read từng đoạn có `offset` / `limit`."
    ))
}

/// Grep in nội dung (`output_mode: content`) của file bí mật, hoặc lọc theo glob trỏ vào file bí mật.
/// Chỉ đếm / liệt kê tên file thì cho qua.
fn pre_grep(input: &Value, cwd: &Path) -> Result<Option<Value>> {
    let Some(ti) = input.get("tool_input") else {
        return Ok(None);
    };
    if str_field(ti, "output_mode") != "content" {
        return Ok(None);
    }
    let path = match str_field(ti, "path") {
        "" => cwd.to_path_buf(),
        p => resolve(&cwd.join(crate::engine::expand_home(p))),
    };
    let root = repo_of(&path.join("x"))?.unwrap_or_else(|| cwd.to_path_buf());
    let engine = Engine::load(&root).context("nạp cấu hình aiguard")?;
    let mut targets = vec![path.clone()];
    let glob = str_field(ti, "glob");
    if !glob.is_empty() {
        // `{.env,*.yml}` / `.env*`: thử tên file mà glob nhắm tới.
        let inner = glob.trim_start_matches("**/").trim_matches(['{', '}']);
        for g in inner.split(',') {
            targets.push(path.join(g.replace('*', "")));
            targets.push(path.join(g.replace('*', "x")));
        }
    }
    let hit = targets
        .iter()
        .find(|t| engine.is_sensitive_at(&t.to_string_lossy(), cwd));
    Ok(hit.and_then(|t| {
        deny(secret_read_msg(
            &t.strip_prefix(cwd).unwrap_or(t).to_string_lossy(),
        ))
    }))
}

fn bytecount_lines(b: &[u8]) -> usize {
    b.iter().filter(|&&c| c == b'\n').count() + usize::from(b.last().is_some_and(|&c| c != b'\n'))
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

fn pre_bash(engine: &Engine, input: &Value, cwd: &Path) -> Option<Value> {
    let ti = input.get("tool_input").cloned().unwrap_or(Value::Null);
    let v = check_command(engine, cwd, str_field(&ti, "command"))?;
    let reason = format!("[aiguard {}] {}", v.id, v.reason);
    if v.ask {
        return Some(json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": reason,
            }
        }));
    }
    deny(reason)
}

/// Kiểm một lệnh shell bằng bash guard với cấu hình của `engine`, chạy ở `cwd` (dùng cho hook và
/// `aiguard explain`).
pub fn check_command(engine: &Engine, cwd: &Path, command: &str) -> Option<crate::bash::Verdict> {
    let absolute = |raw: &str, base: &Path| engine.absolute(raw, base);
    let protected = |p: &Path| engine.is_protected_at(&p.to_string_lossy(), cwd);
    let sensitive = |p: &Path| engine.is_sensitive_at(&p.to_string_lossy(), cwd);
    let quality = |p: &Path| engine.is_quality_config_at(&p.to_string_lossy(), cwd);
    // Chỉ liệt kê khi lệnh xoá / đổi tên / chép đè thư mục (gọi git, tốn vài ms).
    let files = std::cell::OnceCell::new();
    let protected_under = |dir: &Path| -> Vec<std::path::PathBuf> {
        match files.get_or_init(|| engine.protected_files()) {
            Ok(list) => list
                .iter()
                .filter(|f| f.starts_with(dir))
                .cloned()
                .collect(),
            // Không liệt kê được qua git (cwd không phải repo, ví dụ thư mục cha chứa nhiều repo):
            // duyệt thư mục trên đĩa; quá lớn thì coi như có file được bảo vệ (chặn thay vì cho qua).
            Err(_) => engine
                .protected_on_disk(dir, cwd)
                .unwrap_or_else(|| vec![dir.to_path_buf()]),
        }
    };
    // Thư mục không thuộc repo git nào thì không có khái niệm "chưa commit".
    let dirty_under = |dir: &Path| -> Result<Vec<String>, String> {
        let root = git::toplevel(dir).map_err(|e| format!("{e:#}"))?;
        match root {
            None => Ok(Vec::new()),
            Some(root) => git::dirty_under(&root, dir).map_err(|e| format!("{e:#}")),
        }
    };
    let guard = Guard {
        enabled: engine.cfg.bash_guard.enabled,
        allow: &engine.bash_allow,
        deny: &engine.bash_deny,
        root: engine.canon_root(),
        cwd,
        absolute: &absolute,
        is_protected: &protected,
        is_sensitive: &sensitive,
        is_quality_config: &quality,
        protected_under: &protected_under,
        dirty_under: &dirty_under,
    };
    guard.check(command)
}

/// Số vi phạm in ra tối đa sau một lệnh Bash.
const BASH_MAX_FINDINGS: usize = 30;

fn tool_use_id(input: &Value) -> Option<&str> {
    crate::session::safe_id(str_field(input, "tool_use_id"))
}

/// Trạng thái của phiên (file đã ghi, mốc lệnh Bash); input thiếu / sai `session_id` thì lỗi.
fn session_of(input: &Value) -> Result<crate::session::Session> {
    let id = str_field(input, "session_id");
    if id.is_empty() {
        anyhow::bail!("input của hook thiếu `session_id`");
    }
    crate::session::Session::open(id)
}

/// Repo của phiên ở `cwd`: chính repo chứa `cwd`, hoặc các repo con có `.aiguard.yml` khi `cwd`
/// là thư mục cha.
fn roots_at(cwd: &Path) -> Result<Vec<PathBuf>> {
    stop_roots(cwd)
}

/// Ghi giờ bắt đầu lệnh Bash và các repo lúc đó, để PostToolUse biết file nào do lệnh này sửa
/// (kể cả lệnh chạy lâu, và lệnh có `cd` sang repo khác). Không ghi được thì báo cho AI.
fn mark_bash_start(input: &Value, cwd: &Path) -> Option<Value> {
    let result = (|| -> Result<()> {
        let id = tool_use_id(input).context("input của hook thiếu `tool_use_id`")?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        session_of(input)?.mark_bash(id, now, &roots_at(cwd)?)
    })();
    result.err().map(|e| {
        json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "additionalContext": format!("aiguard: không ghi được mốc giờ cho lệnh này ({e:#}), nên file lệnh sửa chỉ được kiểm khi kết thúc (hook Stop)."),
            }
        })
    })
}

/// Đường dẫn tương đối `root` -> tiền tố hiển thị từ `cwd` (repo con khi `cwd` là thư mục cha).
fn prefix_of(root: &Path, cwd: &Path) -> String {
    root.strip_prefix(cwd)
        .ok()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| format!("{}/", p.display()))
        .unwrap_or_default()
}

/// Sau lệnh Bash: kiểm các file đã đổi so với HEAD mà lệnh vừa ghi (mtime từ lúc lệnh bắt đầu),
/// như sau Edit / Write, trong các repo lúc lệnh bắt đầu và lúc lệnh xong (lệnh có `cd`). Lệnh chỉ
/// đọc không ghi file nào nên gần như không tốn gì; không cần danh sách "lệnh chỉ đọc".
fn post_bash(input: &Value, cwd: &Path) -> Result<Option<Value>> {
    let Some(id) = tool_use_id(input) else {
        return Ok(Some(post_context(
            "aiguard: input của hook thiếu `tool_use_id` nên chưa kiểm file do lệnh này sửa; hook Stop sẽ kiểm.".into(),
        )));
    };
    let session = session_of(input)?;
    let Some((start, mut roots)) = session.take_bash(id)? else {
        return Ok(Some(post_context(
            "aiguard: không có mốc giờ của lệnh này (PreToolUse không chạy) nên chưa kiểm file lệnh sửa; hook Stop sẽ kiểm.".into(),
        )));
    };
    for r in roots_at(cwd)? {
        if !roots.contains(&r) {
            roots.push(r);
        }
    }
    // mtime ở một số hệ file chỉ tính theo giây: so từ đầu giây lệnh bắt đầu.
    let start_secs = (start / 1_000_000_000) as u64;
    let mut findings = Vec::new();
    let mut checked = 0usize;
    let mut too_large = Vec::new();
    let mut touched = Vec::new();
    for root in roots.iter().filter(|r| r.is_dir()) {
        let prefix = prefix_of(root, cwd);
        let engine = Engine::load(root)
            .with_context(|| format!("nạp cấu hình aiguard ở {}", root.display()))?;
        let mut written_files = Vec::new();
        for c in git::changed_files(root)? {
            if c.deleted {
                continue;
            }
            let abs = root.join(&c.path);
            let written = std::fs::metadata(&abs)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .is_some_and(|d| d.as_secs() >= start_secs);
            if !written {
                continue;
            }
            touched.push(resolve(&abs));
            let text = match engine.read_source(&c.path)? {
                Source::Text(t) => t,
                Source::TooLarge => {
                    too_large.push(format!("{prefix}{}", c.path));
                    continue;
                }
                Source::Missing | Source::Unsupported => continue,
            };
            written_files.push((c, text));
        }
        checked += written_files.len();
        let bases: Vec<Option<String>> =
            written_files.iter().map(|(c, _)| c.base.clone()).collect();
        let prevs = engine.head_blobs(&bases)?;
        for ((c, text), prev) in written_files.iter().zip(&prevs) {
            for mut f in engine.file_findings(&c.path, text, prev.as_deref(), Stage::Session)? {
                // Cảnh báo chất lượng để hook Stop hỏi (mỗi cái một lần), không nhắc sau từng lệnh.
                if f.category == crate::quality::CATEGORY {
                    continue;
                }
                f.file = format!("{prefix}{}", f.file);
                findings.push(f);
            }
        }
    }
    session.record_written(&touched)?;
    let mut notes = Vec::new();
    if !too_large.is_empty() {
        notes.push(format!(
            "aiguard: lệnh vừa sửa file lớn hơn max_file_bytes, không được kiểm: {}",
            too_large.join(", ")
        ));
    }
    if findings.is_empty() {
        return Ok((!notes.is_empty()).then(|| post_context(notes.join("\n"))));
    }
    let total = findings.len();
    let errors = has_errors(&findings);
    // Lỗi xếp trước để không bị cắt mất.
    findings.sort_by_key(|f| f.severity != Severity::Error);
    findings.truncate(BASH_MAX_FINDINGS);
    let more = if total > BASH_MAX_FINDINGS {
        format!(
            "\n... còn {} vi phạm khác (`aiguard check`).",
            total - BASH_MAX_FINDINGS
        )
    } else {
        String::new()
    };
    let body = format!("{}{more}", report::for_agent(&findings));
    notes.insert(
        0,
        if errors {
            format!("aiguard: lệnh vừa chạy sửa {checked} file và đưa vào {total} vi phạm mới. Sửa ngay (không thêm comment tắt luật):\n{body}")
        } else {
            format!("aiguard cảnh báo trong file lệnh vừa sửa:\n{body}")
        },
    );
    let text = notes.join("\n");
    Ok(Some(if errors {
        json!({ "decision": "block", "reason": text })
    } else {
        post_context(text)
    }))
}

fn post_context(text: String) -> Value {
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": text,
        }
    })
}

/// Áp một lần thay chuỗi như tool Edit; `None` khi không tìm thấy (tool sẽ tự báo lỗi).
/// File xuống dòng CRLF: Claude Code vẫn khớp `old_string` viết bằng LF, nên thử lại với CRLF.
fn apply_edit(text: &str, old: &str, new: &str, all: bool) -> Option<String> {
    if old.is_empty() {
        return text.is_empty().then(|| new.to_string());
    }
    let replace = |old: &str, new: &str| {
        text.contains(old).then(|| {
            if all {
                text.replace(old, new)
            } else {
                text.replacen(old, new, 1)
            }
        })
    };
    replace(old, new).or_else(|| {
        (text.contains("\r\n") && old.contains('\n') && !old.contains('\r'))
            .then(|| replace(&old.replace('\n', "\r\n"), &new.replace('\n', "\r\n")))?
    })
}

fn pre_file(engine: &Engine, input: &Value, tool: &str, abs: &Path) -> Result<Option<Value>> {
    let raw = abs.to_string_lossy();
    if engine.is_protected_at(&raw, &engine.root) {
        return Ok(deny(format!(
            "[aiguard guard.protected-path] `{raw}` là file được bảo vệ (cấu hình guard / hook). Chỉ người dùng được sửa: đưa họ đường dẫn + đoạn cần đổi (dạng diff), hoặc một lệnh shell để họ tự gõ `! <lệnh>` trong ô chat của Claude Code."
        )));
    }
    if engine.is_sensitive_at(&raw, &engine.root) {
        return Ok(deny(format!(
            "[aiguard secret.write-sensitive] `{raw}` là file chứa bí mật (.env / khoá / credentials). Người dùng tự điền; AI chỉ sửa file mẫu (.env.example...)."
        )));
    }
    if engine.is_quality_config_at(&raw, &engine.root) {
        return Ok(Some(json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": format!("[aiguard guard.quality-config] {}", crate::bash::quality_config_msg(&raw)),
            }
        })));
    }
    let Some(rel) = engine.relative(&raw) else {
        return Ok(None);
    };
    if tool == "NotebookEdit" {
        return Ok(None);
    }
    let mut is_new = false;
    let before = match engine.read_source(&rel)? {
        Source::Text(t) => t,
        Source::Missing => {
            is_new = true;
            String::new()
        }
        // Post / Stop cũng bỏ qua các file này; giữ nhất quán.
        Source::TooLarge | Source::Unsupported => return Ok(None),
    };
    let ti = input.get("tool_input").cloned().unwrap_or(Value::Null);
    let edits: Vec<(String, String, bool)> = match tool {
        "Write" => Vec::new(),
        "Edit" => vec![(
            str_field(&ti, "old_string").into(),
            str_field(&ti, "new_string").into(),
            ti.get("replace_all").and_then(Value::as_bool) == Some(true),
        )],
        _ => ti
            .get("edits")
            .and_then(Value::as_array)
            .map(|es| {
                es.iter()
                    .map(|e| {
                        (
                            str_field(e, "old_string").into(),
                            str_field(e, "new_string").into(),
                            e.get("replace_all").and_then(Value::as_bool) == Some(true),
                        )
                    })
                    .collect()
            })
            .context("MultiEdit thiếu `edits`")?,
    };
    let after = if tool == "Write" {
        str_field(&ti, "content").to_string()
    } else {
        let mut text = before.clone();
        for (old, new, all) in &edits {
            match apply_edit(&text, old, new, *all) {
                Some(t) => text = t,
                None => return Ok(None),
            }
        }
        text
    };
    if let Some(language) = lang::detect(&rel)
        && edits
            .iter()
            .any(|(old, new, _)| replaces_code_with_comment(language, old, new))
    {
        return Ok(deny(format!(
            "[aiguard ai.code-replaced-by-comment] Sửa `{rel}` thay code thật bằng comment. Giữ nguyên code không liên quan, chỉ sửa đúng đoạn cần đổi."
        )));
    }
    let errors: Vec<Finding> = engine
        .edit_findings(&rel, &before, &after)?
        .into_iter()
        .filter(|f| f.severity == Severity::Error)
        .collect();
    if errors.is_empty() {
        // Tạo file code mới: nhắc (không chặn) xem quy ước và code có sẵn. Chỉ là chuỗi, không dựng
        // kho symbol trong hook nên không tốn thời gian.
        let had_context =
            !str_field(input, "session_id").is_empty() && session_of(input)?.has_context(abs)?;
        if is_new && tool == "Write" && is_source(&rel) && !had_context {
            return Ok(Some(json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "additionalContext": format!(
                        "aiguard: `{rel}` là file mới. Nếu chưa gọi: `aiguard_context` với path này (quy ước tên / chỗ đặt test, file mẫu) và `aiguard_find_reuse` cho từng helper / component / hàm định viết, để không viết trùng code có sẵn."
                    ),
                }
            })));
        }
        return Ok(None);
    }
    Ok(deny(format!(
        "aiguard chặn: đoạn sửa `{rel}` thêm {} vi phạm. Sửa code theo gợi ý, không thêm comment tắt luật.\n{}",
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
    let new_nonblank = new.lines().filter(|l| !l.trim().is_empty()).count();
    code_lines(old) >= 3 && new_nonblank > 0 && code_lines(new) == 0
}

fn post_file(engine: &Engine, abs: &Path) -> Result<Option<Value>> {
    let Some(rel) = engine.relative(&abs.to_string_lossy()) else {
        return Ok(None);
    };
    // Ngoài repo git (file nháp trong /tmp, thư mục cha chứa nhiều repo): không có HEAD để so, và
    // pre-commit / `aiguard check` cũng không kiểm ở đây.
    if git::toplevel(&engine.root)?.is_none() {
        return Ok(None);
    }
    let text = match engine.read_source(&rel)? {
        Source::Text(t) => t,
        // Không quét file quá lớn (chậm); báo để AI / người dùng biết file này không được kiểm.
        Source::TooLarge => {
            return Ok(Some(json!({
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "additionalContext": format!("aiguard: `{rel}` lớn hơn max_file_bytes ({} byte) nên không được kiểm.", engine.cfg.max_file_bytes),
                }
            })));
        }
        Source::Missing | Source::Unsupported => return Ok(None),
    };
    let prev = engine.head_content(&rel)?;
    let new = engine.file_findings(&rel, &text, prev.as_deref(), Stage::Session)?;
    if new.is_empty() {
        return Ok(None);
    }
    if has_errors(&new) {
        return Ok(Some(json!({
            "decision": "block",
            "reason": format!("aiguard: `{rel}` có {} vi phạm mới. Sửa ngay:\n{}", new.len(), report::for_agent(&new)),
        })));
    }
    Ok(Some(json!({
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": format!("aiguard cảnh báo trong `{rel}`:\n{}", report::for_agent(&new)),
        }
    })))
}

/// Repo cần kiểm khi dừng: repo chứa `cwd`; nếu `cwd` là thư mục cha (không phải git) thì các repo
/// con trực tiếp đã cài aiguard.
fn stop_roots(cwd: &Path) -> Result<Vec<PathBuf>> {
    if let Some(root) = git::toplevel(cwd)? {
        return Ok(vec![root]);
    }
    let mut roots = Vec::new();
    for e in std::fs::read_dir(cwd).with_context(|| format!("đọc {}", cwd.display()))? {
        let p = e?.path();
        // Worktree phụ chưa có cấu hình riêng dùng của worktree chính (`config_home`).
        if p.join(".git").exists() && crate::config::config_home(&p).join(CONFIG_FILE).is_file() {
            roots.push(p);
        }
    }
    roots.sort();
    Ok(roots)
}

/// Kết quả kiểm khi dừng, gom qua mọi repo.
#[derive(Default)]
struct StopFindings {
    errors: Vec<Finding>,
    /// Cảnh báo chất lượng chưa hỏi lần nào.
    quality: Vec<Finding>,
    questions: String,
}

/// Kiểm một repo khi dừng; `prefix` = đường dẫn repo con tính từ `cwd`.
fn stop_root(
    root: &Path,
    prefix: &str,
    active: bool,
    scope: Option<&BTreeSet<PathBuf>>,
    acc: &mut StopFindings,
) -> Result<()> {
    let engine =
        Engine::load(root).with_context(|| format!("nạp cấu hình aiguard ở {}", root.display()))?;
    // Lấy danh sách thay đổi một lần, dùng cho cả kiểm tra lẫn câu hỏi review. Có trạng thái phiên
    // thì chỉ xét file phiên đã ghi: việc dở của người dùng (file sửa từ trước, file untracked của
    // công cụ khác) không phải của phiên này; pre-commit / `aiguard check` vẫn kiểm mọi file. File
    // bị xoá không biết ai xoá nên luôn xét.
    let mut changes = git::changed_files(root)?;
    if let Some(written) = scope {
        changes.retain(|c| c.deleted || written.contains(&resolve(&root.join(&c.path))));
    }
    let mut warnings = Vec::new();
    for mut f in engine.check_changes(Stage::Session, "HEAD", &changes)? {
        if f.severity == Severity::Error {
            f.file = format!("{prefix}{}", f.file);
            acc.errors.push(f);
        } else if f.category == crate::quality::CATEGORY {
            warnings.push(f);
        }
    }
    // Đã chặn một lần trong lượt này thì không hỏi thêm (tránh vòng lặp); để lượt sau.
    if active {
        return Ok(());
    }
    // Cảnh báo chất lượng (hàm phức tạp, code chép, code chết) không chặn mãi: hỏi AI một lần
    // cho mỗi cảnh báo để sửa hoặc giải thích.
    acc.quality.extend(fresh_quality(warnings, root, prefix)?);
    if engine.cfg.review_on_stop {
        let hits = engine
            .review_hits(&engine.review_changes_of(changes)?)
            .into_iter()
            .filter(|h| h.checkpoint.def.stop)
            .collect();
        acc.questions
            .push_str(&review_questions(hits, root, prefix)?);
    }
    Ok(())
}

fn stop(cwd: &Path, input: &Value) -> Result<Option<Value>> {
    let active = input.get("stop_hook_active").and_then(Value::as_bool) == Some(true);
    let mut acc = StopFindings::default();
    // Không có `session_id` (hook gọi tay, client khác): kiểm mọi file đã đổi như trước.
    let scope = if str_field(input, "session_id").is_empty() {
        None
    } else {
        Some(session_of(input)?.written()?)
    };
    for root in stop_roots(cwd)? {
        let prefix = prefix_of(&root, cwd);
        stop_root(&root, &prefix, active, scope.as_ref(), &mut acc)?;
    }
    let StopFindings {
        errors,
        quality,
        questions,
    } = acc;
    // Đã bị chặn một lần mà vẫn còn lỗi: cho dừng để tránh vòng lặp, báo cho người dùng.
    if active && !errors.is_empty() {
        return Ok(Some(json!({
            "systemMessage": format!("aiguard: AI kết thúc khi còn {} vi phạm trong file đã đổi; người dùng cần xem lại (`aiguard check`). Pre-commit / CI chặn lỗi thường, còn `aiguard-allow` mới và test bị xoá chỉ hiện cảnh báo khi commit.", errors.len()),
        })));
    }
    let mut parts = Vec::new();
    if !errors.is_empty() {
        parts.push(format!(
            "aiguard: còn {} vi phạm mới trong các file đã đổi. Sửa trước khi kết thúc:\n{}",
            errors.len(),
            report::for_agent(&errors)
        ));
    }
    if !questions.is_empty() {
        parts.push(if errors.is_empty() {
            format!(
                "aiguard review: thay đổi chạm vùng rủi ro mà máy không tự kết luận được. Trả lời từng câu dưới đây bằng cách đọc code thật (sửa code nếu phát hiện lỗi), báo ngắn kết quả cho người dùng, rồi mới kết thúc. Mỗi câu chỉ hỏi một lần cho mỗi file.\n{questions}"
            )
        } else {
            format!("Ngoài ra, tự review các điểm sau (đọc code thật, sửa nếu cần):\n{questions}")
        });
    }
    if !quality.is_empty() {
        parts.push(format!(
            "aiguard chất lượng (mỗi cảnh báo chỉ hỏi một lần): sửa theo gợi ý (tách hàm, dùng lại code có sẵn, xoá code không dùng); chỗ nào có lý do giữ nguyên thì giải thích ngắn cho người dùng.\n{}",
            report::for_agent(&quality)
        ));
    }
    if !active && let Some(q) = stale_test_question(input)? {
        parts.push(q);
    }
    if parts.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        json!({ "decision": "block", "reason": parts.join("\n\n") }),
    ))
}

/// Code được sửa sau lần chạy test cuối của phiên (hoặc chưa chạy test lần nào): hỏi một lần.
fn stale_test_question(input: &Value) -> Result<Option<String>> {
    if str_field(input, "session_id").is_empty() {
        return Ok(None);
    }
    let session = session_of(input)?;
    let Some(write) = session.stamp_of("write")? else {
        return Ok(None);
    };
    let tested = session.stamp_of("test")?;
    if tested.is_some_and(|t| t >= write) || !session.once("stale-test")? {
        return Ok(None);
    }
    Ok(Some(match tested {
        None => "aiguard: phiên này đã sửa code nhưng chưa chạy test nào. Chạy test liên quan tới phần đã sửa (hoặc nói rõ cho người dùng vì sao không chạy được) trước khi báo xong.".into(),
        Some(_) => "aiguard: code được sửa SAU lần chạy test cuối. Chạy lại test liên quan (hoặc nói rõ cho người dùng vì sao không cần) trước khi báo xong.".into(),
    }))
}

/// File ghi vân tay các cảnh báo chất lượng đã hỏi AI.
const QUALITY_STATE: &str = "aiguard-quality-asked";

/// Cảnh báo chất lượng chưa hỏi lần nào; ghi nhớ để lượt sau không hỏi lại. Cảnh báo không còn
/// (đã sửa, hoặc file về như cũ) thì quên, xuất hiện lại sẽ được hỏi lại.
fn fresh_quality(warnings: Vec<Finding>, root: &Path, prefix: &str) -> Result<Vec<Finding>> {
    let state = git::git_path(root, QUALITY_STATE)?;
    let asked = load_asked(&state)?;
    let current: BTreeSet<String> = warnings
        .iter()
        .map(|f| asked_key(&f.fingerprint, &f.file))
        .collect();
    if current != asked {
        save_asked(&state, &current)?;
    }
    Ok(warnings
        .into_iter()
        .filter(|f| !asked.contains(&asked_key(&f.fingerprint, &f.file)))
        .map(|mut f| {
            f.file = format!("{prefix}{}", f.file);
            f
        })
        .collect())
}

/// File ghi các cặp (checkpoint, file) đã hỏi, trong thư mục git (không lẫn vào working tree).
const REVIEW_STATE: &str = "aiguard-review-asked";

/// Câu hỏi review cho những cặp (checkpoint, file) chưa hỏi; ghi nhớ để lượt sau không hỏi lại.
/// Cặp không còn trong diff thì bỏ khỏi bộ nhớ (đổi lại sau này sẽ được hỏi lại).
fn review_questions(hits: Vec<Hit<'_>>, root: &Path, prefix: &str) -> Result<String> {
    let state = git::git_path(root, REVIEW_STATE)?;
    let asked = load_asked(&state)?;
    let current: BTreeSet<String> = hits
        .iter()
        .flat_map(|h| h.files.iter().map(|f| asked_key(&h.checkpoint.def.id, f)))
        .collect();
    let fresh = select_fresh(hits, &asked, prefix);
    if current != asked {
        save_asked(&state, &current)?;
    }
    Ok(crate::review::report(&fresh))
}

/// Câu hỏi review AI đã nhận qua MCP `aiguard_review`: ghi là đã hỏi để hook Stop không hỏi lại
/// cùng câu cho cùng file.
pub fn remember_review_asked(root: &Path, hits: &[Hit<'_>]) -> Result<()> {
    if hits.is_empty() {
        return Ok(());
    }
    let state = git::git_path(root, REVIEW_STATE)?;
    let mut asked = load_asked(&state)?;
    let before = asked.len();
    asked.extend(
        hits.iter()
            .flat_map(|h| h.files.iter().map(|f| asked_key(&h.checkpoint.def.id, f))),
    );
    if asked.len() != before {
        save_asked(&state, &asked)?;
    }
    Ok(())
}

fn asked_key(id: &str, file: &str) -> String {
    format!("{id}\t{file}")
}

fn load_asked(state: &Path) -> Result<BTreeSet<String>> {
    Ok(git::read_state(state)?
        .map(|t| t.lines().map(String::from).collect())
        .unwrap_or_default())
}

fn save_asked(state: &Path, keys: &BTreeSet<String>) -> Result<()> {
    let lines: Vec<&str> = keys.iter().map(String::as_str).collect();
    git::write_state(state, &lines.join("\n"))
}

/// Bỏ các file đã hỏi khỏi từng checkpoint, thêm tiền tố thư mục (repo con trong thư mục cha).
fn select_fresh<'a>(hits: Vec<Hit<'a>>, asked: &BTreeSet<String>, prefix: &str) -> Vec<Hit<'a>> {
    hits.into_iter()
        .filter_map(|mut h| {
            let id = h.checkpoint.def.id.clone();
            h.files.retain(|f| !asked.contains(&asked_key(&id, f)));
            for f in &mut h.files {
                *f = format!("{prefix}{f}");
            }
            (!h.files.is_empty()).then_some(h)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::testutil::{git, repo as empty_repo};

    fn run_at(cwd: &Path, event: Event, mut input: Value) -> String {
        input["cwd"] = json!(cwd.to_string_lossy());
        run(event, &input).unwrap()
    }

    fn repo() -> tempfile::TempDir {
        let d = empty_repo();
        std::fs::create_dir_all(d.path().join("app")).unwrap();
        std::fs::write(
            d.path().join("app/a.rb"),
            "def f\n  x = g rescue nil\nend\n",
        )
        .unwrap();
        git(d.path(), &["add", "."]);
        git(d.path(), &["commit", "-qm", "init"]);
        d
    }

    fn edit(d: &Path, json_input: Value) -> String {
        run_at(d, Event::PreToolUse, json_input)
    }

    #[test]
    fn xoa_thu_muc_ngoai_repo_git_duyet_dia() {
        // cwd không phải repo (thư mục cha chứa nhiều repo, Desktop...): git không liệt kê được.
        let d = tempfile::tempdir().unwrap();
        let feed = d.path().join("feed_20261103");
        std::fs::create_dir_all(feed.join("sub")).unwrap();
        std::fs::write(feed.join("sub/a.csv"), "x").unwrap();
        let bash = |cmd: String| {
            edit(
                d.path(),
                json!({"tool_name": "Bash", "tool_input": {"command": cmd}}),
            )
        };
        let allowed = |out: String| !out.contains("permissionDecision");
        assert!(allowed(bash(format!("rm -rf {}", feed.display()))));
        assert!(allowed(bash("rm -rf ./khong_co".into())));
        let api = d.path().join("api");
        std::fs::create_dir_all(&api).unwrap();
        std::fs::write(api.join(CONFIG_FILE), "version: 1\n").unwrap();
        let out = bash("rm -rf api".into());
        assert!(
            out.contains("guard.protected-path") && out.contains(CONFIG_FILE),
            "{out}"
        );
    }

    #[test]
    fn khoi_phuc_mot_file_thi_hoi_nguoi_dung() {
        let d = repo();
        let out = edit(
            d.path(),
            json!({"tool_name": "Bash", "tool_input": {"command": "git checkout -- app/a.rb"}}),
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["hookSpecificOutput"]["permissionDecision"], "ask",
            "{out}"
        );
    }

    #[test]
    fn pre_chan_vi_pham_moi_cho_qua_no_cu() {
        let d = repo();
        let path = d.path().join("app/a.rb");
        let e = |old: &str, new: &str| {
            edit(
                d.path(),
                json!({"tool_name": "Edit", "tool_input": {"file_path": path, "old_string": old, "new_string": new}}),
            )
        };
        // Sửa dòng cạnh nợ cũ: cho qua.
        assert_eq!(e("def f\n", "def f(a)\n"), "");
        // Thêm rescue nil mới: chặn.
        let out = e("end", "  y = h rescue nil\nend");
        assert!(
            out.contains("\"deny\"") && out.contains("ruby.rescue-nil"),
            "{out}"
        );
        // old_string không có trong file: tool tự báo lỗi, guard không ý kiến.
        assert_eq!(e("không có", "binding.pry"), "");
    }

    #[test]
    fn pre_edit_tinh_tren_ca_file() {
        let d = repo();
        let path = d.path().join("app/b.rb");
        std::fs::write(
            &path,
            "# aiguard-allow ruby.rescue-nil -- giữ vì API cũ\nx = g rescue nil\ny = 1\ny = 1\n",
        )
        .unwrap();
        // Dòng được allow ở dòng trên vẫn được allow khi sửa.
        let out = edit(
            d.path(),
            json!({"tool_name": "Edit", "tool_input": {"file_path": path, "old_string": "x = g rescue nil", "new_string": "x = g(1) rescue nil"}}),
        );
        assert_eq!(out, "");
        // replace_all đếm đúng số vi phạm thêm vào.
        let out = edit(
            d.path(),
            json!({"tool_name": "Edit", "tool_input": {"file_path": path, "old_string": "y = 1", "new_string": "binding.pry", "replace_all": true}}),
        );
        assert!(out.contains("thêm 2 vi phạm"), "{out}");
        // MultiEdit áp lần lượt.
        let out = edit(
            d.path(),
            json!({"tool_name": "MultiEdit", "tool_input": {"file_path": path, "edits": [
                {"old_string": "y = 1\ny = 1", "new_string": "z = 2"},
                {"old_string": "z = 2", "new_string": "binding.pry"}
            ]}}),
        );
        assert!(out.contains("ruby.debugger"), "{out}");
    }

    /// Tạo file code mới (sạch): không chặn, chỉ nhắc gọi aiguard_context / aiguard_find_reuse.
    #[cfg(feature = "ruby")]
    #[test]
    fn pre_write_file_code_moi_chi_nhac_context() {
        let d = repo();
        let w = |rel: &str, content: &str| {
            edit(
                d.path(),
                json!({"tool_name": "Write", "tool_input": {"file_path": d.path().join(rel), "content": content}}),
            )
        };
        let out = w("app/services/order_service.rb", "class OrderService\nend\n");
        let v: Value = serde_json::from_str(&out).unwrap();
        let ctx = v["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap();
        assert!(
            ctx.contains("aiguard_context") && ctx.contains("aiguard_find_reuse"),
            "{out}"
        );
        assert!(v["hookSpecificOutput"].get("permissionDecision").is_none());
        // File đã có, file test, tài liệu: không nhắc.
        assert_eq!(w("app/a.rb", "def f\nend\n"), "");
        assert_eq!(w("spec/order_service_spec.rb", "x = 1\n"), "");
        assert_eq!(w("docs/a.md", "x\n"), "");
        // Có vi phạm thì vẫn chặn như cũ.
        assert!(w("app/b.rb", "binding.pry\n").contains("\"deny\""));
    }

    #[test]
    fn pre_edit_file_crlf() {
        let d = repo();
        let path = d.path().join("app/w.rb");
        std::fs::write(&path, "a = 1\r\nb = 2\r\n").unwrap();
        let out = edit(
            d.path(),
            json!({"tool_name": "Edit", "tool_input": {"file_path": path, "old_string": "a = 1\nb = 2", "new_string": "a = g rescue nil\nb = 2"}}),
        );
        assert!(out.contains("ruby.rescue-nil"), "{out}");
    }

    #[test]
    fn pre_chan_file_bao_ve_bi_mat_va_lenh_nguy_hiem() {
        let d = repo();
        for p in [
            ".aiguard.yml",
            "app/../.aiguard.yml",
            ".claude/settings.json",
        ] {
            let out = edit(
                d.path(),
                json!({"tool_name": "Write", "tool_input": {"file_path": d.path().join(p), "content": "x"}}),
            );
            assert!(out.contains("guard.protected-path"), "{p}: {out}");
        }
        let out = edit(
            d.path(),
            json!({"tool_name": "Write", "tool_input": {"file_path": d.path().join(".env"), "content": "A=1"}}),
        );
        assert!(out.contains("secret.write-sensitive"), "{out}");
        let out = edit(
            d.path(),
            json!({"tool_name": "Bash", "tool_input": {"command": "git reset --hard"}}),
        );
        assert!(out.contains("git.reset-hard"));
        // File trạng thái của aiguard trong .git, kể cả qua symlink tương đối.
        for cmd in [
            "echo x > .git/aiguard-review-asked",
            "ln -sf hooks/pre-commit .git/aiguard-review-asked",
        ] {
            let out = edit(
                d.path(),
                json!({"tool_name": "Bash", "tool_input": {"command": cmd}}),
            );
            assert!(out.contains("protected"), "{cmd}: {out}");
        }
        let out = edit(
            d.path(),
            json!({"tool_name": "Bash", "session_id": "s", "tool_use_id": "toolu_a", "tool_input": {"command": "cargo test"}}),
        );
        assert_eq!(out, "");
    }

    #[test]
    fn bash_chan_xoa_thu_muc_chua_file_bao_ve() {
        let d = repo();
        // File cục bộ bị gitignore và hook trong .git vẫn được tính.
        std::fs::create_dir_all(d.path().join(".claude")).unwrap();
        std::fs::write(d.path().join(".claude/settings.json"), "{}").unwrap();
        std::fs::write(d.path().join(".gitignore"), ".claude/\n").unwrap();
        std::fs::write(d.path().join(".git/hooks/pre-commit"), "x").unwrap();
        let bash = |cmd: &str| {
            edit(
                d.path(),
                json!({"tool_name": "Bash", "session_id": "s", "tool_use_id": "toolu_b", "tool_input": {"command": cmd}}),
            )
        };
        for cmd in [
            "rm -rf .claude",
            "mv .claude /tmp/x",
            "find . -name pre-commit -delete",
        ] {
            assert!(bash(cmd).contains("guard.protected-path"), "{cmd}");
        }
        assert_eq!(bash("rm -rf app"), "");
    }

    #[test]
    fn monorepo_cwd_la_thu_muc_cha() {
        let parent = tempfile::tempdir().unwrap();
        let api = parent.path().join("api");
        std::fs::create_dir_all(&api).unwrap();
        git(&api, &["init", "-q"]);
        git(&api, &["config", "user.email", "t@t"]);
        git(&api, &["config", "user.name", "t"]);
        std::fs::write(api.join(CONFIG_FILE), "version: 1\n").unwrap();
        git(&api, &["add", "."]);
        git(&api, &["commit", "-qm", "i"]);
        // Sửa cấu hình guard của repo con khi cwd là thư mục cha: chặn.
        let out = edit(
            parent.path(),
            json!({"tool_name": "Write", "tool_input": {"file_path": api.join(CONFIG_FILE), "content": "bash_guard: {enabled: false}\n"}}),
        );
        assert!(out.contains("guard.protected-path"), "{out}");
        let out = edit(
            parent.path(),
            json!({"tool_name": "Bash", "tool_input": {"command": "echo x > api/.aiguard.yml"}}),
        );
        assert!(out.contains("guard.protected-path"), "{out}");
        // Vi phạm trong repo con: Stop từ thư mục cha vẫn thấy.
        std::fs::write(api.join("b.rb"), "binding.pry\n").unwrap();
        let out = run_at(parent.path(), Event::Stop, json!({}));
        assert!(
            out.contains("api/b.rb") && out.contains("\"block\""),
            "{out}"
        );
    }

    #[cfg(feature = "ruby")]
    #[test]
    fn stop_hoi_canh_bao_chat_luong_mot_lan() {
        let d = repo();
        std::fs::write(
            d.path().join("app/b.rb"),
            "class Lonely\n  def go\n  end\nend\n",
        )
        .unwrap();
        let out = run_at(d.path(), Event::Stop, json!({}));
        assert!(
            out.contains("quality.deadcode") && out.contains("\"block\""),
            "{out}"
        );
        // Đã hỏi: lượt sau không chặn lại vì cùng cảnh báo.
        assert_eq!(run_at(d.path(), Event::Stop, json!({})), "");
        // Cảnh báo được sửa rồi xuất hiện lại thì hỏi lại.
        std::fs::remove_file(d.path().join("app/b.rb")).unwrap();
        assert_eq!(run_at(d.path(), Event::Stop, json!({})), "");
        std::fs::write(
            d.path().join("app/b.rb"),
            "class Lonely\n  def go\n  end\nend\n",
        )
        .unwrap();
        assert!(run_at(d.path(), Event::Stop, json!({})).contains("quality.deadcode"));
    }

    #[test]
    fn pre_chan_thay_code_bang_comment() {
        let d = repo();
        let path = d.path().join("app/c.rb");
        std::fs::write(&path, "a = 1\nb = 2\nc = 3\n").unwrap();
        let out = edit(
            d.path(),
            json!({"tool_name": "Edit", "tool_input": {"file_path": path, "old_string": "a = 1\nb = 2\nc = 3\n", "new_string": "# giữ nguyên\n"}}),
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

    fn bash_in(d: &Path, session: &str, event: Event, id: &str, cmd: &str) -> String {
        run_at(
            d,
            event,
            json!({"tool_name": "Bash", "session_id": session, "tool_use_id": id, "tool_input": {"command": cmd}}),
        )
    }

    fn bash(d: &Path, event: Event, id: &str, cmd: &str) -> String {
        bash_in(d, "sess-bash", event, id, cmd)
    }

    #[test]
    #[cfg(feature = "ruby")]
    fn sau_lenh_bash_kiem_file_lenh_vua_sua() {
        let d = repo();
        // Lệnh chỉ đọc: không file nào ghi sau mốc, không ý kiến.
        assert_eq!(
            bash(d.path(), Event::PreToolUse, "toolu_1", "git status"),
            ""
        );
        assert_eq!(
            bash(d.path(), Event::PostToolUse, "toolu_1", "git status"),
            ""
        );

        // Lệnh sửa file bằng shell đưa vào lỗi: chặn ngay, không đợi Stop.
        bash(d.path(), Event::PreToolUse, "toolu_2", "sed -i ...");
        std::fs::write(d.path().join("app/b.rb"), "binding.pry\n").unwrap();
        let out = bash(d.path(), Event::PostToolUse, "toolu_2", "sed -i ...");
        assert!(
            out.contains("\"block\"") && out.contains("ruby.debugger"),
            "{out}"
        );
        assert!(out.contains("app/b.rb"), "{out}");

        // File sửa TRƯỚC khi lệnh bắt đầu (mốc ở tương lai) không bị nhắc lại sau mỗi lệnh.
        let future = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            + 10_000_000_000;
        crate::session::Session::open("sess-bash")
            .unwrap()
            .mark_bash("toolu_3", future, &[d.path().to_path_buf()])
            .unwrap();
        assert_eq!(bash(d.path(), Event::PostToolUse, "toolu_3", "ls"), "");
    }

    #[test]
    #[cfg(feature = "ruby")]
    fn lenh_bash_co_cd_giua_thu_muc_cha_va_repo_con() {
        let parent = tempfile::tempdir().unwrap();
        let api = parent.path().join("api");
        std::fs::create_dir_all(&api).unwrap();
        git(&api, &["init", "-q"]);
        git(&api, &["config", "user.email", "t@t"]);
        git(&api, &["config", "user.name", "t"]);
        std::fs::write(api.join(CONFIG_FILE), "version: 1\n").unwrap();
        git(&api, &["add", "."]);
        git(&api, &["commit", "-qm", "i"]);
        let parent = resolve(parent.path());
        let api = parent.join("api");
        // Pre ở thư mục cha, Post ở repo con (lệnh `cd api && ...`): vẫn kiểm, không báo thiếu mốc.
        bash_in(
            &parent,
            "sess-cd",
            Event::PreToolUse,
            "toolu_c1",
            "cd api && sed -i '' x a.rb",
        );
        std::fs::write(api.join("a.rb"), "binding.pry\n").unwrap();
        let out = bash_in(
            &api,
            "sess-cd",
            Event::PostToolUse,
            "toolu_c1",
            "cd api && sed",
        );
        assert!(
            out.contains("ruby.debugger") && !out.contains("mốc giờ"),
            "{out}"
        );
        // Ngược lại: Pre ở repo con, Post ở thư mục cha.
        bash_in(
            &api,
            "sess-cd",
            Event::PreToolUse,
            "toolu_c2",
            "echo > b.rb && cd ..",
        );
        std::fs::write(api.join("b.rb"), "binding.pry\n").unwrap();
        let out = bash_in(&parent, "sess-cd", Event::PostToolUse, "toolu_c2", "x");
        assert!(
            out.contains("api/b.rb") && !out.contains("mốc giờ"),
            "{out}"
        );
    }

    #[test]
    fn sau_lenh_bash_thieu_moc_thi_bao_ro() {
        let d = repo();
        // PreToolUse không chạy (hook cũ): báo rõ là chưa kiểm, không im lặng.
        let out = bash(d.path(), Event::PostToolUse, "toolu_9", "make");
        assert!(out.contains("không có mốc giờ"), "{out}");
        let out = run_at(
            d.path(),
            Event::PostToolUse,
            json!({"tool_name": "Bash", "session_id": "s", "tool_input": {"command": "make"}}),
        );
        assert!(out.contains("tool_use_id"), "{out}");
        // tool_use_id lạ (có `/`) không được dùng làm tên file.
        let out = bash(d.path(), Event::PreToolUse, "../../x", "ls");
        assert!(out.contains("tool_use_id"), "{out}");
    }

    #[test]
    #[cfg(feature = "ruby")]
    fn stop_chi_kiem_file_phien_da_ghi() {
        let d = repo();
        // Việc dở của người dùng từ trước phiên: có vi phạm nhưng không phải của phiên này.
        std::fs::write(d.path().join("app/old.rb"), "binding.pry\n").unwrap();
        let stop = |active: bool| {
            run_at(
                d.path(),
                Event::Stop,
                json!({"session_id": "sess-stop", "stop_hook_active": active}),
            )
        };
        assert_eq!(stop(false), "");
        // Phiên ghi một file có vi phạm: Stop chặn, chỉ nêu file đó.
        std::fs::write(d.path().join("app/new.rb"), "binding.pry\n").unwrap();
        run_at(
            d.path(),
            Event::PostToolUse,
            json!({"tool_name": "Write", "session_id": "sess-stop", "tool_input": {"file_path": d.path().join("app/new.rb")}}),
        );
        let out = stop(false);
        assert!(
            out.contains("app/new.rb") && !out.contains("app/old.rb"),
            "{out}"
        );
        // Không có session_id: kiểm mọi file đã đổi như trước.
        let out = run_at(d.path(), Event::Stop, json!({}));
        assert!(out.contains("app/old.rb"), "{out}");
    }

    #[test]
    fn stop_bat_allow_them_qua_shell_va_test_bi_xoa() {
        let d = repo();
        std::fs::create_dir_all(d.path().join("spec")).unwrap();
        std::fs::write(
            d.path().join("spec/a_spec.rb"),
            "it 'a' do\n  expect(1).to eq 1\nend\n",
        )
        .unwrap();
        git(d.path(), &["add", "."]);
        git(d.path(), &["commit", "-qm", "spec"]);
        std::fs::write(
            d.path().join("app/a.rb"),
            "def f\n  x = g rescue nil\nend\nbinding.pry # aiguard-allow ruby.debugger -- tạm\n",
        )
        .unwrap();
        std::fs::remove_file(d.path().join("spec/a_spec.rb")).unwrap();
        let out = run_at(d.path(), Event::Stop, json!({}));
        assert!(out.contains("universal.bypass.aiguard-allow"), "{out}");
        assert!(out.contains("universal.test.removed"), "{out}");
    }

    #[test]
    fn stop_hoi_review_mot_lan_cho_moi_file() {
        let d = repo();
        std::fs::create_dir_all(d.path().join("app/controllers")).unwrap();
        std::fs::write(
            d.path().join("app/controllers/application_controller.rb"),
            "class ApplicationController\n  def f\n    request.format.html?\n  end\nend\n",
        )
        .unwrap();
        let out = run_at(d.path(), Event::Stop, json!({}));
        assert!(out.contains("\"block\""), "{out}");
        assert!(out.contains("favicon.ico"), "{out}");
        assert!(
            out.contains("app/controllers/application_controller.rb"),
            "{out}"
        );
        // Lượt sau, cùng thay đổi: không hỏi lại.
        assert_eq!(run_at(d.path(), Event::Stop, json!({})), "");
        // Thêm fallback mới ở file khác: chỉ hỏi phần mới.
        std::fs::write(
            d.path().join("app/a.rb"),
            "def f\n  x = g rescue nil\n  y = h || 0\nend\n",
        )
        .unwrap();
        let out = run_at(d.path(), Event::Stop, json!({}));
        assert!(out.contains("app/a.rb"), "{out}");
        assert!(!out.contains("favicon.ico"), "{out}");
        // Đã chặn một lần trong lượt (stop_hook_active) thì không hỏi thêm.
        std::fs::write(d.path().join("config.ru"), "run App\n").unwrap();
        std::fs::create_dir_all(d.path().join("db/migrate")).unwrap();
        std::fs::write(d.path().join("db/migrate/1_a.rb"), "x = 1\n").unwrap();
        assert_eq!(
            run_at(d.path(), Event::Stop, json!({"stop_hook_active": true})),
            ""
        );
        // Tắt bằng cấu hình.
        std::fs::write(d.path().join(".aiguard.yml"), "review_on_stop: false\n").unwrap();
        assert_eq!(run_at(d.path(), Event::Stop, json!({})), "");
    }

    #[test]
    fn cau_da_tra_loi_qua_mcp_review_thi_stop_khong_hoi_lai() {
        let d = repo();
        std::fs::create_dir_all(d.path().join("app/controllers")).unwrap();
        std::fs::write(
            d.path().join("app/controllers/search_controller.rb"),
            "class SearchController\n  def index\n    render json: Item.where(q: params[:q])\n  end\nend\n",
        )
        .unwrap();
        let engine = Engine::load(d.path()).unwrap();
        let hits = engine.review_hits(&engine.review_changes_worktree().unwrap());
        assert!(!hits.is_empty());
        remember_review_asked(d.path(), &hits).unwrap();
        assert_eq!(run_at(d.path(), Event::Stop, json!({})), "");
    }

    #[test]
    fn branch_sua_bug_khong_co_test_thi_hoi_tai_hien() {
        let d = repo();
        std::fs::write(d.path().join("app/a.rb"), "def f\n  1\nend\n").unwrap();
        // Branch thường: không hỏi.
        let out = run_at(d.path(), Event::Stop, json!({}));
        assert!(!out.contains("tái hiện"), "{out}");
        git(d.path(), &["checkout", "-qb", "fix/6328-car-detail"]);
        std::fs::write(d.path().join("app/a.rb"), "def f\n  2\nend\n").unwrap();
        let out = run_at(d.path(), Event::Stop, json!({}));
        assert!(
            out.contains("tái hiện") && out.contains("app/a.rb"),
            "{out}"
        );
        // Có file test trong thay đổi: không hỏi.
        git(d.path(), &["checkout", "-q", "--", "app/a.rb"]);
        std::fs::create_dir_all(d.path().join("spec")).unwrap();
        std::fs::write(d.path().join("app/b.rb"), "def g\n  1\nend\n").unwrap();
        std::fs::write(
            d.path().join("spec/b_spec.rb"),
            "it 'a' do\n  expect(g).to eq 1\nend\n",
        )
        .unwrap();
        let out = run_at(d.path(), Event::Stop, json!({}));
        assert!(!out.contains("tái hiện"), "{out}");
    }

    #[test]
    fn sua_ham_private_trong_controller_chi_hoi_dau_vao() {
        let d = repo();
        std::fs::create_dir_all(d.path().join("app/controllers")).unwrap();
        let path = d.path().join("app/controllers/search_controller.rb");
        std::fs::write(
            &path,
            "class SearchController\n  def index\n    x\n  end\nend\n",
        )
        .unwrap();
        git(d.path(), &["add", "."]);
        git(d.path(), &["commit", "-qm", "c"]);
        std::fs::write(
            &path,
            "class SearchController\n  def index\n    x\n  end\n\n  private\n\n  def normalize(raw)\n    raw.is_a?(Hash) ? raw : {}\n  end\nend\n",
        )
        .unwrap();
        let out = run_at(d.path(), Event::Stop, json!({}));
        assert!(
            out.contains("review.endpoint-input") || out.contains("Giá trị từ request"),
            "{out}"
        );
        assert!(!out.contains("CSRF") && !out.contains("IDOR"), "{out}");
        // Thêm filter xác thực: hỏi đủ bộ câu về quyền truy cập.
        std::fs::write(
            &path,
            "class SearchController\n  skip_before_action :verify_authenticity_token\n  def index\n    x\n  end\nend\n",
        )
        .unwrap();
        let out = run_at(d.path(), Event::Stop, json!({}));
        assert!(out.contains("CSRF"), "{out}");
    }

    /// File trạng thái bị thay bằng symlink (trỏ tới pre-commit): hook không ghi theo link.
    #[cfg(unix)]
    #[test]
    fn file_trang_thai_review_la_symlink_thi_khong_ghi_theo() {
        let d = repo();
        let hooks = d.path().join(".git/hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        std::fs::write(
            hooks.join("pre-commit"),
            "#!/bin/sh\nexec aiguard check --staged\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "hooks/pre-commit",
            d.path().join(".git/aiguard-review-asked"),
        )
        .unwrap();
        std::fs::create_dir_all(d.path().join("db/migrate")).unwrap();
        std::fs::write(d.path().join("db/migrate/1_a;touch x;.rb"), "x = 1\n").unwrap();
        let out = run_at(d.path(), Event::Stop, json!({}));
        assert!(out.contains("không phải file thường"), "{out}");
        assert_eq!(
            std::fs::read_to_string(hooks.join("pre-commit")).unwrap(),
            "#!/bin/sh\nexec aiguard check --staged\n"
        );
    }

    #[test]
    fn dau_phien_nap_huong_dan_va_chan_doc_ca_file_lon() {
        let d = repo();
        let out = run_at(d.path(), Event::SessionStart, json!({"source": "startup"}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "SessionStart");
        assert!(
            v["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap()
                .contains("aiguard_check_changes")
        );
        // Có `.mcp.json` đăng ký aiguard: hướng dẫn đủ đã nằm trong MCP, đầu phiên chỉ nhắc ngắn.
        std::fs::write(
            d.path().join(".mcp.json"),
            r#"{"mcpServers": {"aiguard": {"command": "aiguard", "args": ["serve"]}}}"#,
        )
        .unwrap();
        let out = run_at(d.path(), Event::SessionStart, json!({"source": "startup"}));
        let v: Value = serde_json::from_str(&out).unwrap();
        let ctx = v["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap();
        assert!(
            ctx.contains("MCP server `aiguard`") && ctx.len() < 400,
            "{ctx}"
        );
        std::fs::remove_file(d.path().join(".mcp.json")).unwrap();
        assert!(GUIDANCE.chars().count() < 4096);
        assert!(GUIDANCE.contains("aiguard_context") && GUIDANCE.contains("aiguard_find_reuse"));

        let big: String = (0..500).map(|i| format!("def m{i}\nend\n")).collect();
        std::fs::write(d.path().join("big.rb"), &big).unwrap();
        std::fs::write(d.path().join("small.rb"), "x = 1\n").unwrap();
        std::fs::write(d.path().join("big.md"), &big).unwrap();
        let read = |args: Value| {
            run_at(
                d.path(),
                Event::PreToolUse,
                json!({"tool_name": "Read", "tool_input": args}),
            )
        };
        let out = read(json!({"file_path": d.path().join("big.rb")}));
        assert!(
            out.contains("read.large-file") && out.contains("aiguard_outline"),
            "{out}"
        );
        // Đọc từng đoạn, file nhỏ, file không phải code: cho qua.
        assert_eq!(
            read(json!({"file_path": d.path().join("big.rb"), "offset": 100, "limit": 50})),
            ""
        );
        assert_eq!(read(json!({"file_path": d.path().join("small.rb")})), "");
        assert_eq!(read(json!({"file_path": d.path().join("big.md")})), "");
        assert_eq!(read(json!({"file_path": d.path().join("khong-co.rb")})), "");
        // Tắt bằng cấu hình.
        std::fs::write(d.path().join(".aiguard.yml"), "read_outline_lines: 0\n").unwrap();
        assert_eq!(read(json!({"file_path": d.path().join("big.rb")})), "");
    }

    #[test]
    fn doc_grep_file_bi_mat_bi_chan() {
        let d = repo();
        std::fs::write(d.path().join(".env"), "A=1\n").unwrap();
        let pre = |tool: &str, args: Value| {
            run_at(
                d.path(),
                Event::PreToolUse,
                json!({"tool_name": tool, "tool_input": args}),
            )
        };
        let out = pre("Read", json!({"file_path": d.path().join(".env")}));
        assert!(out.contains("secret.read") && out.contains("deny"), "{out}");
        // Có offset / limit cũng chặn; file mẫu thì cho.
        let out = pre(
            "Read",
            json!({"file_path": d.path().join(".env"), "offset": 1, "limit": 2}),
        );
        assert!(out.contains("secret.read"), "{out}");
        assert_eq!(
            pre("Read", json!({"file_path": d.path().join(".env.example")})),
            ""
        );
        let out = pre(
            "Grep",
            json!({"pattern": "A", "path": d.path().join(".env"), "output_mode": "content"}),
        );
        assert!(out.contains("secret.read"), "{out}");
        let out = pre(
            "Grep",
            json!({"pattern": "A", "glob": ".env*", "output_mode": "content"}),
        );
        assert!(out.contains("secret.read"), "{out}");
        // Chỉ liệt kê file / đếm: cho qua.
        assert_eq!(
            pre(
                "Grep",
                json!({"pattern": "A", "path": d.path().join(".env"), "output_mode": "files_with_matches"})
            ),
            ""
        );
        assert_eq!(
            pre(
                "Grep",
                json!({"pattern": "A", "glob": "*.rb", "output_mode": "content"})
            ),
            ""
        );
        // Monitor chạy lệnh shell: cùng lớp kiểm với Bash.
        let out = pre("Monitor", json!({"command": "git reset --hard"}));
        assert!(out.contains("git.reset-hard"), "{out}");
    }

    #[test]
    fn chan_lap_lai_va_che_do_khong_hoi() {
        let d = repo();
        let bash = |cmd: &str, extra: Value| {
            let mut input = json!({"tool_name": "Bash", "session_id": "sess-loop", "tool_input": {"command": cmd}});
            for (k, v) in extra.as_object().unwrap() {
                input[k] = v.clone();
            }
            let out = run_at(d.path(), Event::PreToolUse, input);
            serde_json::from_str::<Value>(&out).unwrap()["hookSpecificOutput"].clone()
        };
        let first = bash("git reset --hard", json!({}));
        let r = first["permissionDecisionReason"].as_str().unwrap();
        assert!(r.contains("Không viết lại"), "{r}");
        bash("git reset --hard HEAD", json!({}));
        let third = bash("git reset --hard HEAD~1", json!({}));
        let r = third["permissionDecisionReason"].as_str().unwrap();
        assert!(r.contains("chặn 3 lần") && r.contains("DỪNG"), "{r}");
        // `ask` khi không ai trả lời: thành chặn.
        let ask = bash("git add -A", json!({}));
        assert_eq!(ask["permissionDecision"], "ask");
        let denied = bash(
            "git add -A",
            json!({"permission_mode": "bypassPermissions"}),
        );
        assert_eq!(denied["permissionDecision"], "deny");
        assert_eq!(rule_of("[aiguard git.add-all] x"), "git.add-all");
        assert_eq!(rule_of("lỗi"), "aiguard");
    }

    #[test]
    fn stop_nhac_chay_test_sau_khi_sua_code() {
        let d = repo();
        let sid = "sess-test-stale";
        let post_write = || {
            run_at(
                d.path(),
                Event::PostToolUse,
                json!({"tool_name": "Write", "session_id": sid, "tool_input": {"file_path": d.path().join("app/a.rb")}}),
            )
        };
        let stop = || run_at(d.path(), Event::Stop, json!({"session_id": sid}));
        std::fs::write(d.path().join("app/a.rb"), "def f\n  1\nend\n").unwrap();
        post_write();
        let out = stop();
        assert!(out.contains("chưa chạy test"), "{out}");
        // Hỏi một lần.
        assert!(!stop().contains("chưa chạy test"));
        // Chạy test sau khi sửa: không hỏi.
        let sid2 = "sess-test-ok";
        run_at(
            d.path(),
            Event::PostToolUse,
            json!({"tool_name": "Write", "session_id": sid2, "tool_input": {"file_path": d.path().join("app/a.rb")}}),
        );
        run_at(
            d.path(),
            Event::PreToolUse,
            json!({"tool_name": "Bash", "session_id": sid2, "tool_input": {"command": "bundle exec rspec spec/a_spec.rb"}}),
        );
        let out = run_at(d.path(), Event::Stop, json!({"session_id": sid2}));
        assert!(!out.contains("test"), "{out}");
    }

    #[test]
    fn dau_phien_bao_cau_hinh_noi_long_va_nen_ngu_canh() {
        let d = repo();
        std::fs::write(
            d.path().join(".aiguard.yml"),
            "bash_guard: {enabled: false}\n",
        )
        .unwrap();
        let out = run_at(d.path(), Event::SessionStart, json!({"source": "compact"}));
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(
            v["systemMessage"]
                .as_str()
                .unwrap()
                .contains("bash_guard.enabled = false")
        );
        assert!(
            v["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap()
                .contains("full: true")
        );
    }

    #[test]
    fn git_loi_thi_bao_loi_khong_cho_qua() {
        let d = repo();
        // Mất object: HEAD vẫn trỏ commit nhưng git không đọc được.
        std::fs::remove_dir_all(d.path().join(".git/objects")).unwrap();
        std::fs::create_dir(d.path().join(".git/objects")).unwrap();
        std::fs::write(d.path().join("app/n.rb"), "x\n").unwrap();
        // Lần đầu chặn để AI thấy lỗi, lần sau cho dừng nhưng báo người dùng.
        let out = run_at(d.path(), Event::Stop, json!({}));
        assert!(
            out.contains("\"block\"") && out.contains("không kiểm được"),
            "{out}"
        );
        let out = run_at(d.path(), Event::Stop, json!({"stop_hook_active": true}));
        assert!(
            out.contains("systemMessage") && !out.contains("\"block\""),
            "{out}"
        );
    }
}
