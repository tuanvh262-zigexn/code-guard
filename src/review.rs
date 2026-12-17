//! Checkpoint review: những điểm máy không tự kết luận được (danh tính người gọi, IDOR, fallback có
//! lý do không, chi phí hạ tầng...). Diff chạm đúng vùng thì đưa cho AI các câu hỏi của lens tương
//! ứng để nó tự trả lời (hook Stop), hoặc in ra khi review PR (`codeguard review`).
//!
//! Kích hoạt: đường dẫn khớp `paths` và, nếu có `pattern`, số chỗ khớp trong file tăng so với bản
//! trước (thêm mới, không tính chỗ đã có).

use anyhow::{Context, Result, bail};
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::rule::FileKind;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointDef {
    pub id: String,
    pub lens: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub files: FileKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// `false`: chỉ hiện trong `codeguard review`, hook Stop không hỏi.
    #[serde(default = "yes")]
    pub stop: bool,
    pub questions: Vec<String>,
    #[serde(default)]
    pub examples: CheckpointExamples,
}

fn yes() -> bool {
    true
}

/// Đường dẫn phải / không được kích hoạt. Checkpoint có `pattern`: `đường dẫn :: dòng thêm mới`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointExamples {
    #[serde(default)]
    pub hit: Vec<String>,
    #[serde(default)]
    pub miss: Vec<String>,
}

pub struct Checkpoint {
    pub def: CheckpointDef,
    pub origin: String,
    paths: Option<GlobSet>,
    exclude: Option<GlobSet>,
    re: Option<Regex>,
}

fn globs(patterns: &[String], what: &str) -> Result<Option<GlobSet>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        b.add(Glob::new(p).with_context(|| format!("{what}: glob sai `{p}`"))?);
    }
    Ok(Some(b.build()?))
}

impl Checkpoint {
    pub fn compile(def: CheckpointDef, origin: &str) -> Result<Self> {
        let ctx = format!("checkpoint `{}` ({origin})", def.id);
        if def.id.trim().is_empty() || def.title.trim().is_empty() || def.questions.is_empty() {
            bail!("{ctx}: thiếu id / title / questions");
        }
        if !def.id.starts_with("review.") {
            bail!("{ctx}: id phải bắt đầu bằng `review.`");
        }
        if def.paths.is_empty() && def.pattern.is_none() {
            bail!("{ctx}: cần `paths` hoặc `pattern`");
        }
        let re = match &def.pattern {
            Some(p) => Some(Regex::new(p).with_context(|| format!("{ctx}: regex sai"))?),
            None => None,
        };
        Ok(Self {
            paths: globs(&def.paths, &ctx)?,
            exclude: globs(&def.exclude, &ctx)?,
            re,
            origin: origin.to_string(),
            def,
        })
    }

    /// Đường dẫn có thuộc phạm vi checkpoint không (chưa xét `pattern`).
    pub fn covers(&self, rel: &str) -> bool {
        if self.exclude.as_ref().is_some_and(|g| g.is_match(rel)) {
            return false;
        }
        if self.paths.as_ref().is_some_and(|g| !g.is_match(rel)) {
            return false;
        }
        let is_test = crate::lang::detect(rel).is_some_and(|l| l.is_test_file(rel));
        match self.def.files {
            FileKind::All => true,
            FileKind::Source => !is_test,
            FileKind::Test => is_test,
        }
    }

    pub fn needs_text(&self) -> bool {
        self.re.is_some()
    }

    /// File `rel` (nội dung mới / cũ, `None` = không có) có kích hoạt checkpoint không.
    pub fn hits(&self, rel: &str, new: Option<&str>, old: Option<&str>) -> bool {
        if !self.covers(rel) {
            return false;
        }
        let Some(re) = &self.re else { return true };
        let count = |t: Option<&str>| t.map_or(0, |t| re.find_iter(t).count());
        count(new) > count(old)
    }

    /// Ví dụ `hit` / `miss` phải đúng.
    pub fn verify_examples(&self) -> Result<()> {
        let split = |e: &str| match e.split_once(" :: ") {
            Some((p, l)) => (p.to_string(), Some(format!("{l}\n"))),
            None => (e.to_string(), None),
        };
        if self.def.examples.hit.is_empty() {
            bail!("checkpoint `{}` thiếu ví dụ hit", self.def.id);
        }
        for e in &self.def.examples.hit {
            let (path, line) = split(e);
            if self.re.is_some() && line.is_none() {
                bail!(
                    "checkpoint `{}`: ví dụ hit cần dạng `đường dẫn :: dòng`: {e}",
                    self.def.id
                );
            }
            if !self.hits(&path, line.as_deref().or(Some("")), None) {
                bail!(
                    "checkpoint `{}`: ví dụ hit không kích hoạt: {e}",
                    self.def.id
                );
            }
        }
        for e in &self.def.examples.miss {
            let (path, line) = split(e);
            if self.hits(&path, line.as_deref().or(Some("")), None) {
                bail!(
                    "checkpoint `{}`: ví dụ miss lại kích hoạt: {e}",
                    self.def.id
                );
            }
        }
        Ok(())
    }
}

/// Đọc phần `checkpoints:` của một file luật (cùng file với `rules:`).
pub fn parse_file(text: &str, origin: &str) -> Result<Vec<Checkpoint>> {
    let file: crate::rule::RuleFile =
        serde_yaml::from_str(text).with_context(|| format!("YAML hỏng: {origin}"))?;
    file.checkpoints
        .into_iter()
        .map(|d| Checkpoint::compile(d, origin))
        .collect()
}

/// Checkpoint bị kích hoạt cùng các file gây ra nó.
pub struct Hit<'a> {
    pub checkpoint: &'a Checkpoint,
    pub files: Vec<String>,
}

/// Danh sách câu hỏi cho AI / người review.
pub fn report(hits: &[Hit]) -> String {
    let mut out = String::new();
    for h in hits {
        let d = &h.checkpoint.def;
        let mut files: Vec<&str> = h.files.iter().map(String::as_str).take(5).collect();
        if h.files.len() > 5 {
            files.push("…");
        }
        out.push_str(&format!(
            "\n## {} [{}] — {}\n",
            d.title,
            d.lens,
            files.join(", ")
        ));
        for q in &d.questions {
            out.push_str(&format!("- {q}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_co_san_hop_le_va_vi_du_dung() {
        let mut ids = std::collections::HashSet::new();
        let packs = std::iter::once(("review", crate::lang::REVIEW_CHECKPOINTS))
            .chain(crate::lang::modules().iter().map(|m| (m.id, m.rules)));
        for (name, text) in packs {
            for c in parse_file(text, name).unwrap() {
                c.verify_examples().unwrap();
                assert!(ids.insert(c.def.id.clone()), "trùng id {}", c.def.id);
            }
        }
        assert!(ids.len() >= 10);
    }

    #[test]
    fn pattern_chi_tinh_cho_them_moi() {
        let c = parse_file(crate::lang::REVIEW_CHECKPOINTS, "review")
            .unwrap()
            .into_iter()
            .find(|c| c.def.id == "review.fallback")
            .unwrap();
        let old = "a = x || 1\n";
        assert!(!c.hits("app/a.rb", Some("a = x || 1\nb = 2\n"), Some(old)));
        assert!(c.hits("app/a.rb", Some("a = x || 1\nb = y || 2\n"), Some(old)));
        assert!(!c.hits("app/a.rb", None, Some(old)));
    }

    #[test]
    fn bao_cao_liet_ke_cau_hoi_va_file() {
        let cps = parse_file(crate::lang::REVIEW_CHECKPOINTS, "review").unwrap();
        let c = cps.iter().find(|c| c.def.id == "review.migration").unwrap();
        let text = report(&[Hit {
            checkpoint: c,
            files: vec!["db/migrate/1_a.rb".into()],
        }]);
        assert!(text.contains("db/migrate/1_a.rb"));
        assert!(text.contains("metadata lock"));
    }
}
