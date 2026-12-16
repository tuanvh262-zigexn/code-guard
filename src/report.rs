//! Định dạng kết quả cho người (terminal) và cho AI (hook / MCP).

use crate::finding::{Finding, Severity};
use std::collections::BTreeMap;

const AGENT_LIMIT: usize = 30;

fn sev(s: Severity) -> &'static str {
    match s {
        Severity::Error => "error",
        Severity::Warning => "warning",
    }
}

/// Gọn cho AI: mỗi vi phạm một dòng kèm cách sửa, tối đa 30 dòng.
pub fn for_agent(findings: &[Finding]) -> String {
    let mut lines: Vec<String> = findings
        .iter()
        .take(AGENT_LIMIT)
        .map(|f| {
            let fix = f
                .fix
                .as_deref()
                .map(|x| format!(" Cách sửa: {x}"))
                .unwrap_or_default();
            format!(
                "- {}:{} [{} {}] {}{} | `{}`",
                f.file,
                f.line,
                sev(f.severity),
                f.rule_id,
                f.message,
                fix,
                f.snippet
            )
        })
        .collect();
    if findings.len() > AGENT_LIMIT {
        lines.push(format!(
            "... và {} vi phạm khác.",
            findings.len() - AGENT_LIMIT
        ));
    }
    lines.join("\n")
}

/// Cho người đọc ở terminal.
pub fn human(findings: &[Finding]) -> String {
    let mut out = String::new();
    for f in findings {
        out += &format!(
            "{}:{}: {} [{}] {}\n    {}\n",
            f.file,
            f.line,
            sev(f.severity),
            f.rule_id,
            f.message,
            f.snippet
        );
        if let Some(fix) = &f.fix {
            out += &format!("    → {fix}\n");
        }
    }
    let errors = findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    out += &format!("{} lỗi, {} cảnh báo.\n", errors, findings.len() - errors);
    out
}

/// In kết quả cho lệnh CLI: JSON hoặc dạng đọc.
pub fn print(findings: &[Finding], json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(findings)?);
    } else {
        print!("{}", human(findings));
    }
    Ok(())
}

/// Báo file bỏ qua vì quá lớn (ra stderr để không lẫn với JSON).
pub fn skipped(too_large: &[String], max: u64) {
    if !too_large.is_empty() {
        eprintln!(
            "Bỏ qua {} file lớn hơn max_file_bytes ({max} byte): {}",
            too_large.len(),
            too_large.join(", ")
        );
    }
}

/// Tóm tắt số vi phạm theo luật (cho `audit`).
pub fn summary(findings: &[Finding]) -> String {
    let mut by_rule: BTreeMap<&str, (Severity, usize)> = BTreeMap::new();
    for f in findings {
        by_rule.entry(&f.rule_id).or_insert((f.severity, 0)).1 += 1;
    }
    let mut rows: Vec<_> = by_rule.into_iter().collect();
    rows.sort_by(|a, b| b.1.1.cmp(&a.1.1).then(a.0.cmp(b.0)));
    let mut out = String::from("Số lượng | Mức    | Luật\n");
    for (id, (s, n)) in rows {
        out += &format!("{n:>8} | {:<7}| {id}\n", sev(s));
    }
    out
}
