//! Baseline: khoá nợ cũ để chỉ chặn vi phạm mới. Chỉ được co lại, không tự phình ra.

use crate::finding::{Finding, subtract};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Baseline {
    pub version: u32,
    /// fingerprint -> mục nợ (có đếm số lần lặp).
    pub entries: BTreeMap<String, Entry>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Entry {
    pub rule_id: String,
    pub file: String,
    pub count: usize,
}

/// Bí mật không bao giờ được khoá vào baseline: key đã lộ phải xoay, không phải "nợ cũ".
pub fn is_secret(f: &Finding) -> bool {
    f.rule_id.starts_with("universal.secret.") || f.rule_id == "universal.file.sensitive"
}

impl Baseline {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
        for f in findings.iter().filter(|f| !is_secret(f)) {
            entries
                .entry(f.fingerprint.clone())
                .and_modify(|e| e.count += 1)
                .or_insert_with(|| Entry {
                    rule_id: f.rule_id.clone(),
                    file: f.file.clone(),
                    count: 1,
                });
        }
        Self {
            version: 1,
            entries,
        }
    }

    /// `Ok(None)` khi chưa có baseline; file hỏng là lỗi (không âm thầm bỏ qua).
    pub fn load(path: &Path) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let text =
            std::fs::read_to_string(path).with_context(|| format!("đọc {}", path.display()))?;
        let b: Self = serde_json::from_str(&text)
            .with_context(|| format!("baseline hỏng: {}", path.display()))?;
        Ok(Some(b))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(self)? + "\n")
            .with_context(|| format!("ghi {}", path.display()))
    }

    fn as_findings(&self) -> Vec<Finding> {
        self.entries
            .iter()
            .flat_map(|(fp, e)| {
                std::iter::repeat_n(
                    Finding {
                        rule_id: e.rule_id.clone(),
                        severity: Default::default(),
                        category: String::new(),
                        file: e.file.clone(),
                        line: 0,
                        snippet: String::new(),
                        message: String::new(),
                        fix: None,
                        fingerprint: fp.clone(),
                    },
                    e.count,
                )
            })
            .collect()
    }

    /// Vi phạm chưa có trong baseline; bí mật luôn được báo.
    pub fn new_findings(&self, current: Vec<Finding>) -> Vec<Finding> {
        let (secrets, rest): (Vec<_>, Vec<_>) = current.into_iter().partition(is_secret);
        let mut out = subtract(rest, &self.as_findings());
        out.extend(secrets);
        out
    }

    /// Số mục nợ trong baseline đã được sửa (không còn xuất hiện).
    pub fn resolved_count(&self, current: &[Finding]) -> usize {
        subtract(self.as_findings(), current).len()
    }

    pub fn len(&self) -> usize {
        self.entries.values().map(|e| e.count).sum()
    }

    /// Cập nhật baseline theo hướng chỉ co lại. Có vi phạm mới thì từ chối, trừ khi `allow_grow`.
    pub fn ratchet(old: Option<&Self>, current: &[Finding], allow_grow: bool) -> Result<Self> {
        if let Some(old) = old {
            // Bí mật không vào baseline và được báo riêng; không tính là "nợ tăng".
            let grown: Vec<Finding> = old
                .new_findings(current.to_vec())
                .into_iter()
                .filter(|f| !is_secret(f))
                .collect();
            if !grown.is_empty() && !allow_grow {
                bail!(
                    "{} vi phạm mới chưa có trong baseline (ví dụ {}:{} {}). Sửa chúng, hoặc chạy lại với --allow-grow nếu thật sự muốn khoá thêm nợ.",
                    grown.len(),
                    grown[0].file,
                    grown[0].line,
                    grown[0].rule_id
                );
            }
        }
        Ok(Self::from_findings(current))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::sample;

    #[test]
    fn baseline_chi_chan_vi_pham_moi() {
        let old = vec![sample("r", "a.rb", "x")];
        let b = Baseline::from_findings(&old);
        let now = vec![sample("r", "a.rb", "x"), sample("r", "a.rb", "y")];
        let new = b.new_findings(now);
        assert_eq!(new.len(), 1);
        assert_eq!(new[0].snippet, "y");
    }

    #[test]
    fn baseline_khong_tu_phinh() {
        let b = Baseline::from_findings(&[sample("r", "a.rb", "x")]);
        let now = vec![sample("r", "a.rb", "x"), sample("r", "a.rb", "y")];
        assert!(Baseline::ratchet(Some(&b), &now, false).is_err());
        assert!(Baseline::ratchet(Some(&b), &now, true).is_ok());
        let fixed = Baseline::ratchet(Some(&b), &[], false).unwrap();
        assert!(fixed.entries.is_empty());
        assert_eq!(b.resolved_count(&[]), 1);
    }

    #[test]
    fn bi_mat_khong_vao_baseline() {
        let secret = sample("universal.secret.aws-access-key", "a.yml", "k");
        let b = Baseline::from_findings(&[secret.clone(), sample("r", "a.rb", "x")]);
        assert_eq!(b.len(), 1);
        let new = b.new_findings(vec![secret, sample("r", "a.rb", "x")]);
        assert_eq!(new.len(), 1);
        assert!(is_secret(&new[0]));
        // Chạy lại baseline khi repo còn bí mật: không bị coi là nợ tăng.
        let again = vec![
            sample("universal.secret.aws-access-key", "a.yml", "k"),
            sample("r", "a.rb", "x"),
        ];
        assert!(Baseline::ratchet(Some(&b), &again, false).is_ok());
    }
}
