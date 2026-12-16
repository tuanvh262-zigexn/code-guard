//! MCP server qua stdio (JSON-RPC 2.0, mỗi dòng một message).

use crate::engine::Engine;
use crate::finding::Severity;
use crate::rule::{Examples, FileKind, RuleDef, Scope, Stage};
use crate::{git, lang, promote, report};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::io::{BufRead, Write};
use std::path::Path;

const PROTOCOL_VERSION: &str = "2025-06-18";

fn tools() -> Value {
    json!([
        {
            "name": "codeguard_rules",
            "description": "Liệt kê luật codeguard áp cho một file (hoặc một ngôn ngữ). Gọi TRƯỚC khi viết code để biết điều cấm và cách viết đúng.",
            "inputSchema": {"type": "object", "properties": {
                "path": {"type": "string", "description": "Đường dẫn file sắp sửa/tạo (tương đối hoặc tuyệt đối)."},
                "language": {"type": "string", "description": "Id ngôn ngữ (ruby, typescript, python...) nếu chưa có file."}
            }}
        },
        {
            "name": "codeguard_check_file",
            "description": "Kiểm tra một file: trả về vi phạm MỚI so với HEAD (nợ cũ không tính).",
            "inputSchema": {"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}}}
        },
        {
            "name": "codeguard_check_changes",
            "description": "Kiểm tra mọi file đã đổi so với HEAD. Gọi trước khi báo hoàn thành.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "codeguard_promote_rule",
            "description": "Biến lỗi bắt được khi review thành luật vĩnh viễn trong .codeguard/rules/promoted.yml. Bắt buộc có ví dụ bad; trả về số chỗ đang khớp trong repo để soát bắt nhầm. Chỉ dùng khi người dùng yêu cầu.",
            "inputSchema": {"type": "object", "required": ["id", "pattern", "message", "bad_examples"], "properties": {
                "id": {"type": "string", "description": "Dạng project.<nhóm>.<tên>"},
                "pattern": {"type": "string", "description": "Regex cú pháp Rust (không lookaround), so từng dòng."},
                "not_pattern": {"type": "string"},
                "message": {"type": "string"},
                "fix": {"type": "string", "description": "Cách sửa đúng."},
                "severity": {"type": "string", "enum": ["error", "warning"]},
                "languages": {"type": "array", "items": {"type": "string"}},
                "paths": {"type": "array", "items": {"type": "string"}},
                "exclude": {"type": "array", "items": {"type": "string"}},
                "files": {"type": "string", "enum": ["all", "source", "test"]},
                "scope": {"type": "string", "enum": ["code", "comment", "any"]},
                "bad_examples": {"type": "array", "items": {"type": "string"}},
                "good_examples": {"type": "array", "items": {"type": "string"}},
                "requires": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Điều kiện version, ví dụ {\"rails\": \">=7\"}."},
                "dry_run": {"type": "boolean", "description": "true = chỉ chạy thử, không ghi file."}
            }}
        }
    ])
}

fn strings(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn opt_str(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(String::from)
}

fn enum_arg<T: serde::de::DeserializeOwned + Default>(v: &Value, key: &str) -> Result<T> {
    match v.get(key) {
        None => Ok(T::default()),
        Some(x) => serde_json::from_value(x.clone())
            .with_context(|| format!("giá trị `{key}` không hợp lệ")),
    }
}

pub fn rule_def_from_args(a: &Value) -> Result<RuleDef> {
    let req = |k: &str| {
        opt_str(a, k)
            .filter(|s| !s.is_empty())
            .with_context(|| format!("thiếu `{k}`"))
    };
    let languages = strings(a, "languages");
    Ok(RuleDef {
        id: req("id")?,
        severity: enum_arg::<Severity>(a, "severity")?,
        category: "convention".into(),
        languages: if languages.is_empty() {
            vec!["*".into()]
        } else {
            languages
        },
        paths: strings(a, "paths"),
        exclude: strings(a, "exclude"),
        files: enum_arg::<FileKind>(a, "files")?,
        scope: enum_arg::<Scope>(a, "scope")?,
        stages: vec![Stage::Edit, Stage::Session, Stage::Commit, Stage::Ci],
        pattern: req("pattern")?,
        not_pattern: opt_str(a, "not_pattern"),
        message: req("message")?,
        fix: opt_str(a, "fix"),
        examples: Examples {
            bad: strings(a, "bad_examples"),
            good: strings(a, "good_examples"),
        },
        requires: a
            .get("requires")
            .and_then(Value::as_object)
            .map(|o| {
                o.iter()
                    .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                    .collect()
            })
            .unwrap_or_default(),
    })
}

fn call_tool(root: &Path, name: &str, a: &Value) -> Result<String> {
    let engine = Engine::load(root)?;
    match name {
        "codeguard_rules" => {
            let rel = opt_str(a, "path").and_then(|p| engine.relative(&p));
            let language = match (&rel, opt_str(a, "language")) {
                (Some(r), _) => lang::detect(r),
                (None, Some(id)) => lang::by_id(&id),
                (None, None) => None,
            };
            let mut out = String::new();
            for r in engine.active_rules(rel.as_deref().unwrap_or("")) {
                let applies = match (language, &rel) {
                    (Some(l), Some(r_path)) => {
                        r.applies_to(r_path, l, l.is_test_file(r_path), Stage::Session)
                    }
                    (Some(l), None) => r.def.languages.iter().any(|x| x == "*" || x == l.id),
                    (None, _) => true,
                };
                if applies {
                    let sev = if r.def.severity == Severity::Error {
                        "error"
                    } else {
                        "warning"
                    };
                    out += &format!("- [{sev}] {}: {}", r.def.id, r.def.message);
                    if let Some(fix) = &r.def.fix {
                        out += &format!(" Cách đúng: {fix}");
                    }
                    out.push('\n');
                }
            }
            Ok(if out.is_empty() {
                "Không có luật nào áp dụng.".into()
            } else {
                out
            })
        }
        "codeguard_check_file" => {
            let path = opt_str(a, "path").context("thiếu `path`")?;
            let rel = engine.relative(&path).context("file nằm ngoài repo")?;
            let text = engine.read_source(&rel).with_context(|| {
                format!("không đọc được `{rel}` (không tồn tại hoặc không phải file nguồn)")
            })?;
            let new = engine.delta(
                &rel,
                &text,
                git::head_content(root, &rel).as_deref(),
                Stage::Session,
            );
            Ok(if new.is_empty() {
                format!("`{rel}`: không có vi phạm mới.")
            } else {
                report::for_agent(&new)
            })
        }
        "codeguard_check_changes" => {
            let new = engine.check_changed(Stage::Session)?;
            Ok(if new.is_empty() {
                "Không có vi phạm mới trong các file đã đổi.".into()
            } else {
                report::for_agent(&new)
            })
        }
        "codeguard_promote_rule" => {
            let dry = a.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
            let outcome = promote::promote(&engine, rule_def_from_args(a)?, dry)?;
            Ok(serde_json::to_string_pretty(&outcome)?)
        }
        other => bail!("tool không tồn tại: {other}"),
    }
}

fn handle(root: &Path, req: &Value) -> Option<Value> {
    let id = req.get("id")?.clone(); // notification: không trả lời
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);
    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": params.get("protocolVersion").and_then(Value::as_str).unwrap_or(PROTOCOL_VERSION),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "codeguard", "version": env!("CARGO_PKG_VERSION")},
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tools()})),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            // Lỗi của tool trả về dạng isError để AI đọc được, không phải lỗi giao thức.
            Ok(match call_tool(root, name, &args) {
                Ok(text) => json!({"content": [{"type": "text", "text": text}]}),
                Err(e) => {
                    json!({"content": [{"type": "text", "text": format!("{e:#}")}], "isError": true})
                }
            })
        }
        _ => Err(json!({"code": -32601, "message": format!("method không hỗ trợ: {method}")})),
    };
    Some(match result {
        Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
        Err(e) => json!({"jsonrpc": "2.0", "id": id, "error": e}),
    })
}

pub fn serve(root: &Path) -> Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(&line) {
            Ok(req) => handle(root, &req),
            Err(e) => Some(
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": e.to_string()}}),
            ),
        };
        if let Some(r) = resp {
            writeln!(stdout, "{r}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn giao_thuc_co_ban() {
        let d = tempfile::tempdir().unwrap();
        let init = handle(d.path(), &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})).unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
        assert!(
            handle(
                d.path(),
                &json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
            )
            .is_none()
        );
        let list = handle(
            d.path(),
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        )
        .unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 4);
        let rules = handle(d.path(), &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "codeguard_rules", "arguments": {"path": "spec/a_spec.rb"}}})).unwrap();
        let text = rules["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("ruby.test.focused") && !text.contains("js.console"));
        let bad = handle(d.path(), &json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "codeguard_check_file", "arguments": {}}})).unwrap();
        assert_eq!(bad["result"]["isError"], true);
    }
}
