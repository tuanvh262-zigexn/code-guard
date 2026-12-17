//! Luật regex khai báo bằng YAML. Regex sai là lỗi ngay khi nạp, không bị bỏ qua âm thầm.

use crate::finding::Severity;
use crate::lang::Language;
use anyhow::{Context, Result, bail};
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Thời điểm kiểm tra. Luật chỉ chạy ở các stage nó khai báo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    /// Đoạn code AI sắp ghi (PreToolUse).
    Edit,
    /// Sau khi AI sửa file và khi AI định dừng (PostToolUse, Stop).
    Session,
    /// git pre-commit.
    Commit,
    /// Chạy tay / CI (`codeguard check`, `audit`, `baseline`).
    Ci,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Bỏ qua dòng comment.
    #[default]
    Code,
    /// Chỉ dòng comment.
    Comment,
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum FileKind {
    #[default]
    All,
    Source,
    Test,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Examples {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bad: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub good: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDef {
    pub id: String,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default = "default_category")]
    pub category: String,
    /// Id ngôn ngữ trong bảng `lang::LANGUAGES`; `*` = mọi ngôn ngữ code / cấu hình. File tài liệu
    /// (`text`: .md, .txt...) chỉ chịu luật ghi rõ `text`, vì tài liệu hay trích code xấu làm ví dụ.
    #[serde(default = "all_languages")]
    pub languages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub files: FileKind,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default = "all_stages")]
    pub stages: Vec<Stage>,
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_pattern: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    #[serde(default)]
    pub examples: Examples,
    /// Điều kiện version của dự án, ví dụ `{rails: ">=6.1"}`. Thiếu version thì luật không chạy.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub requires: BTreeMap<String, String>,
}

fn default_category() -> String {
    "convention".into()
}
fn all_languages() -> Vec<String> {
    vec!["*".into()]
}
fn all_stages() -> Vec<Stage> {
    vec![Stage::Edit, Stage::Session, Stage::Commit, Stage::Ci]
}

#[derive(Debug, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    #[serde(default)]
    pub rules: Vec<RuleDef>,
    /// Checkpoint review (xem `review.rs`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checkpoints: Vec<crate::review::CheckpointDef>,
}

pub struct Rule {
    pub def: RuleDef,
    /// Nơi khai báo luật (tên pack hoặc đường dẫn file), để báo lỗi và chặn ghi đè.
    pub origin: String,
    re: Regex,
    not_re: Option<Regex>,
    paths: Option<GlobSet>,
    exclude: Option<GlobSet>,
}

/// GlobSet từ danh sách glob; rỗng thì `None` (không giới hạn). `what` ghi vào lỗi glob sai.
pub(crate) fn globs(patterns: &[String], what: &str) -> Result<Option<GlobSet>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        b.add(Glob::new(p).with_context(|| format!("{what}: glob sai `{p}`"))?);
    }
    Ok(Some(b.build()?))
}

impl Rule {
    pub fn compile(def: RuleDef, origin: &str) -> Result<Self> {
        let ctx = || format!("luật `{}` ({origin})", def.id);
        if def.id.trim().is_empty() || def.message.trim().is_empty() {
            bail!("luật trong {origin} thiếu id hoặc message");
        }
        for l in &def.languages {
            if l != "*" && !crate::lang::is_known_language(l) {
                bail!("{}: ngôn ngữ không tồn tại `{l}`", ctx());
            }
        }
        let re = Regex::new(&def.pattern).with_context(ctx)?;
        let not_re = def
            .not_pattern
            .as_deref()
            .map(Regex::new)
            .transpose()
            .with_context(ctx)?;
        for (component, c) in &def.requires {
            crate::version::satisfies("0", c)
                .with_context(|| format!("{}: điều kiện `{component}: {c}`", ctx()))?;
        }
        let paths = globs(&def.paths, "paths").with_context(ctx)?;
        let exclude = globs(&def.exclude, "exclude").with_context(ctx)?;
        Ok(Self {
            def,
            origin: origin.into(),
            re,
            not_re,
            paths,
            exclude,
        })
    }

    pub fn applies_to(&self, rel_path: &str, lang: &Language, is_test: bool, stage: Stage) -> bool {
        self.def.stages.contains(&stage)
            && self
                .def
                .languages
                .iter()
                .any(|l| l == lang.id || (l == "*" && lang.id != "text"))
            && match self.def.files {
                FileKind::All => true,
                FileKind::Source => !is_test,
                FileKind::Test => is_test,
            }
            && self.paths.as_ref().is_none_or(|g| g.is_match(rel_path))
            && !self.exclude.as_ref().is_some_and(|g| g.is_match(rel_path))
    }

    pub fn matches_line(&self, line: &str, is_comment: bool) -> bool {
        let in_scope = match self.def.scope {
            Scope::Code => !is_comment,
            Scope::Comment => is_comment,
            Scope::Any => true,
        };
        in_scope
            && self.re.is_match(line)
            && !self.not_re.as_ref().is_some_and(|r| r.is_match(line))
    }

    /// `None` nếu dự án thoả `requires`; ngược lại là lý do luật không chạy.
    pub fn version_gap(&self, versions: &BTreeMap<String, String>) -> Result<Option<String>> {
        for (component, c) in &self.def.requires {
            let Some(v) = versions.get(component) else {
                return Ok(Some(format!("chưa biết version {component} (cần {c})")));
            };
            if !crate::version::satisfies(v, c)
                .with_context(|| format!("versions.{component} trong .codeguard.yml"))?
            {
                return Ok(Some(format!("{component} {v} không thoả {c}")));
            }
        }
        Ok(None)
    }

    /// Kiểm tra ví dụ `bad` phải khớp, `good` không được khớp.
    pub fn verify_examples(&self) -> Result<()> {
        let as_comment = self.def.scope == Scope::Comment;
        for bad in &self.def.examples.bad {
            if !self.matches_line(bad, as_comment) {
                bail!("luật `{}`: ví dụ bad không bị bắt: {bad}", self.def.id);
            }
        }
        for good in &self.def.examples.good {
            if self.matches_line(good, as_comment) {
                bail!("luật `{}`: ví dụ good bị bắt nhầm: {good}", self.def.id);
            }
        }
        Ok(())
    }
}

pub fn parse_file(text: &str, origin: &str) -> Result<Vec<Rule>> {
    let file: RuleFile =
        serde_yaml::from_str(text).with_context(|| format!("YAML luật hỏng: {origin}"))?;
    file.rules
        .into_iter()
        .map(|d| Rule::compile(d, origin))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moi_bo_luat_co_san_hop_le_va_vi_du_dung() {
        let mut ids = std::collections::HashSet::new();
        let packs = std::iter::once(("universal", crate::lang::UNIVERSAL_RULES))
            .chain(crate::lang::modules().iter().map(|m| (m.id, m.rules)));
        for (name, text) in packs {
            for rule in parse_file(text, name).unwrap() {
                rule.verify_examples().unwrap();
                assert!(
                    !rule.def.examples.bad.is_empty(),
                    "luật {} thiếu ví dụ bad",
                    rule.def.id
                );
                assert!(ids.insert(rule.def.id.clone()), "trùng id {}", rule.def.id);
            }
        }
    }

    #[test]
    fn id_dung_tien_to_va_regex_khong_dung_lop_unicode_co_dem() {
        // `\w{40}` / `\d{2}` với regex Unicode dựng bảng rất lớn (chậm mỗi lần nạp hook).
        let counted = Regex::new(r"\\[wdsWDS](\{\d|[*+]?\{)|\[[^\]]*\\[wd][^\]]*\]\{\d").unwrap();
        let packs = std::iter::once(("universal", "universal", crate::lang::UNIVERSAL_RULES))
            .chain(
                crate::lang::modules()
                    .iter()
                    .map(|m| (m.id, m.rule_prefix, m.rules)),
            );
        for (name, prefix, text) in packs {
            for rule in parse_file(text, name).unwrap() {
                assert!(
                    rule.def.id.starts_with(&format!("{prefix}.")),
                    "luật {} của {name} phải bắt đầu bằng `{prefix}.`",
                    rule.def.id
                );
                for p in std::iter::once(&rule.def.pattern).chain(&rule.def.not_pattern) {
                    assert!(
                        !counted.is_match(p),
                        "luật {}: dùng lớp ASCII thay \\w/\\d có đếm: {p}",
                        rule.def.id
                    );
                }
            }
        }
    }

    #[test]
    fn regex_sai_bao_loi() {
        let err = parse_file("rules:\n  - id: x\n    pattern: '('\n    message: m\n", "t")
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("luật `x`"));
    }

    #[test]
    fn truong_la_bao_loi() {
        assert!(parse_file("rules:\n  - id: x\n    patern: a\n    message: m\n", "t").is_err());
    }
}
