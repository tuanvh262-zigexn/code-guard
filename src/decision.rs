//! Nhật ký các lần guard chặn / hỏi (JSONL, mỗi dòng một quyết định), để xem luật nào hay chặn
//! nhầm, luật nào AI hay cố lách (`aiguard stats`).
//!
//! Đặt ở `$XDG_STATE_HOME/aiguard/decisions.jsonl` (mặc định `~/.local/state/...`). Lệnh được che
//! các giá trị giống bí mật và cắt ngắn trước khi ghi.

use anyhow::{Context, Result};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Quá cỡ này thì đổi tên file cũ thành `.1` và ghi file mới.
const MAX_BYTES: u64 = 5_000_000;
const MAX_DETAIL: usize = 300;

pub struct Entry<'a> {
    pub tool: &'a str,
    pub rule: &'a str,
    pub decision: &'a str,
    pub cwd: &'a Path,
    pub detail: &'a str,
}

fn log_path() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    std::env::var_os("XDG_STATE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".local/state"))
        })
        .map(|d| d.join("aiguard/decisions.jsonl"))
}

/// Che giá trị giống bí mật (mật khẩu / token sau `=` hoặc `:`, chuỗi dài ngẫu nhiên) và cắt ngắn.
pub fn redact(s: &str) -> String {
    static KV: OnceLock<Regex> = OnceLock::new();
    static LONG: OnceLock<Regex> = OnceLock::new();
    let kv = KV.get_or_init(|| {
        Regex::new(r"(?i)(pass(word|wd)?|token|secret|api[_-]?key|auth(orization)?|bearer|cookie)([\x22']?\s*[:=]\s*|\s+)((?i:bearer|basic)\s+)?[^\s\x22',;&|]+")
            .expect("regex hằng")
    });
    let long = LONG.get_or_init(|| Regex::new(r"[A-Za-z0-9+/_\-]{32,}={0,2}").expect("regex hằng"));
    let out = kv.replace_all(s, "${1}${4}***");
    let out = long.replace_all(&out, "***");
    let mut out = out.into_owned();
    if out.chars().count() > MAX_DETAIL {
        out = out.chars().take(MAX_DETAIL).collect::<String>() + "…";
    }
    out
}

/// Ghi một quyết định. Nhật ký chỉ để thống kê: ghi không được thì bỏ qua, không làm hỏng
/// quyết định chặn / hỏi của hook.
pub fn log(e: &Entry) {
    let Some(path) = log_path() else {
        return;
    };
    let _ = append(&path, e);
}

fn append(path: &Path, e: &Entry) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if std::fs::metadata(path).is_ok_and(|m| m.len() > MAX_BYTES) {
        std::fs::rename(path, path.with_extension("jsonl.1"))?;
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let line = json!({
        "ts": ts,
        "tool": e.tool,
        "rule": e.rule,
        "decision": e.decision,
        "cwd": e.cwd.to_string_lossy(),
        "detail": redact(e.detail),
    });
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    f.write_all(format!("{line}\n").as_bytes())?;
    Ok(())
}

/// Thống kê `days` ngày gần nhất: số lần chặn / hỏi theo luật, kèm ví dụ gần nhất.
pub fn stats(days: u64) -> Result<String> {
    let path = log_path().context("không có HOME / XDG_STATE_HOME")?;
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(format!(
                "Chưa có quyết định nào ({} chưa tồn tại).",
                path.display()
            ));
        }
        Err(e) => return Err(e).with_context(|| format!("đọc {}", path.display())),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let since = now.saturating_sub(days * 86_400);
    // luật -> (chặn, hỏi, ví dụ gần nhất)
    let mut by_rule: BTreeMap<String, (usize, usize, String)> = BTreeMap::new();
    let mut bad = 0usize;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            bad += 1;
            continue;
        };
        if v["ts"].as_u64().unwrap_or(0) < since {
            continue;
        }
        let e = by_rule
            .entry(v["rule"].as_str().unwrap_or("?").to_string())
            .or_default();
        if v["decision"] == "ask" {
            e.1 += 1;
        } else {
            e.0 += 1;
        }
        e.2 = v["detail"].as_str().unwrap_or("").to_string();
    }
    if by_rule.is_empty() {
        return Ok(format!("Không có quyết định nào trong {days} ngày qua."));
    }
    let mut rows: Vec<_> = by_rule.into_iter().collect();
    rows.sort_by_key(|(_, (d, a, _))| std::cmp::Reverse(d + a));
    let mut out = format!("aiguard {days} ngày qua (chặn / hỏi theo luật):\n");
    for (rule, (d, a, ex)) in rows {
        out.push_str(&format!(
            "  {rule:<32} chặn {d:>4}  hỏi {a:>4}   vd: {ex}\n"
        ));
    }
    if bad > 0 {
        out.push_str(&format!(
            "({bad} dòng hỏng trong {} bị bỏ qua)\n",
            path.display()
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn che_bi_mat_va_cat_ngan() {
        let r = redact("curl -H 'Authorization: Bearer abc' -d password=hunter2 x");
        assert!(!r.contains("hunter2"), "{r}");
        assert!(!r.contains("abc'"), "{r}");
        let r = redact(&format!("echo {}", "A".repeat(40)));
        assert_eq!(r, "echo ***");
        assert!(redact(&"x ".repeat(400)).ends_with('…'));
    }
}
