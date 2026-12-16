//! Kết quả vi phạm, dấu vân tay (fingerprint) và phép trừ "chỉ lấy vi phạm mới".

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Warning,
    #[default]
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub category: String,
    pub file: String,
    pub line: usize,
    pub snippet: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    pub fingerprint: String,
}

/// Vân tay không phụ thuộc số dòng: thêm/bớt dòng phía trên không làm vi phạm cũ thành "mới".
pub fn fingerprint(rule_id: &str, file: &str, line_text: &str) -> String {
    let normalized: String = line_text.split_whitespace().collect::<Vec<_>>().join(" ");
    let digest = Sha256::new()
        .chain_update(rule_id)
        .chain_update("|")
        .chain_update(file)
        .chain_update("|")
        .chain_update(normalized)
        .finalize();
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// Trừ theo multiset: một vân tay xuất hiện N lần ở `previous` thì chỉ N lần đầu ở `current`
/// được coi là cũ. Nhờ vậy dán thêm một dòng y hệt dòng vi phạm cũ vẫn bị bắt.
pub fn subtract(current: Vec<Finding>, previous: &[Finding]) -> Vec<Finding> {
    let mut budget: HashMap<&str, usize> = HashMap::new();
    for f in previous {
        *budget.entry(f.fingerprint.as_str()).or_default() += 1;
    }
    current
        .into_iter()
        .filter(|f| match budget.get_mut(f.fingerprint.as_str()) {
            Some(n) if *n > 0 => {
                *n -= 1;
                false
            }
            _ => true,
        })
        .collect()
}

pub fn has_errors(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.severity == Severity::Error)
}

#[cfg(test)]
pub fn sample(rule_id: &str, file: &str, text: &str) -> Finding {
    Finding {
        rule_id: rule_id.into(),
        severity: Severity::Error,
        category: "test".into(),
        file: file.into(),
        line: 1,
        snippet: text.into(),
        message: String::new(),
        fix: None,
        fingerprint: fingerprint(rule_id, file, text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn van_tay_bo_qua_khoang_trang() {
        assert_eq!(
            fingerprint("r", "a.rb", "  x  =  1 "),
            fingerprint("r", "a.rb", "x = 1")
        );
        assert_ne!(
            fingerprint("r", "a.rb", "x = 1"),
            fingerprint("r", "b.rb", "x = 1")
        );
    }

    #[test]
    fn tru_theo_so_lan_xuat_hien() {
        let old = vec![sample("r", "a.rb", "x")];
        let now = vec![
            sample("r", "a.rb", "x"),
            sample("r", "a.rb", "x"),
            sample("r", "a.rb", "y"),
        ];
        let new = subtract(now, &old);
        assert_eq!(new.len(), 2);
    }
}
