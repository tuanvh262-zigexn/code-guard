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
    /// Chạy tay / CI (`aiguard check`, `audit`, `baseline`).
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
    /// Regex xét trên tối đa `CONTEXT_LINES` dòng ngay phía trên; khớp thì dòng vi phạm được bỏ qua
    /// (ví dụ comment `// SAFETY:` đặt trên khối `unsafe`). Ví dụ của luật viết nhiều dòng (`\n`):
    /// dòng cuối là dòng xét, các dòng trước là ngữ cảnh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    /// Như `not_before` nhưng xét tối đa `CONTEXT_LINES_AFTER` dòng ngay phía dưới, dừng ở dòng trống
    /// / dòng đóng heredoc (câu SQL nhiều dòng có WHERE ở dòng sau). Ví dụ nhiều dòng của luật có `not_after`: dòng ĐẦU là dòng xét.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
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
    not_before: Option<Regex>,
    not_after: Option<Regex>,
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
        let not_before = def
            .not_before
            .as_deref()
            .map(Regex::new)
            .transpose()
            .with_context(ctx)?;
        let not_after = def
            .not_after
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
            not_before,
            not_after,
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

    /// Dòng khớp được miễn nhờ các dòng ngay phía trên (`not_before`); `above` là các dòng trước dòng
    /// đang xét theo thứ tự trong file, chỉ xét tối đa `CONTEXT_LINES` dòng cuối.
    pub fn excused_by(&self, above: &[&str]) -> bool {
        let Some(re) = &self.not_before else {
            return false;
        };
        above
            .iter()
            .rev()
            .take(CONTEXT_LINES)
            .any(|l| re.is_match(l))
    }

    /// Dòng khớp được miễn nhờ các dòng ngay phía dưới (`not_after`); `below` là các dòng sau dòng
    /// đang xét, chỉ xét tối đa `CONTEXT_LINES_AFTER` dòng đầu.
    pub fn excused_after(&self, below: &[&str]) -> bool {
        let Some(re) = &self.not_after else {
            return false;
        };
        for l in below.iter().take(CONTEXT_LINES_AFTER) {
            let t = l.trim();
            // Hết khối: dòng trống, hoặc dòng đóng heredoc (`SQL`, `EOS`).
            if t.is_empty() || t.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
                return false;
            }
            if re.is_match(l) {
                return true;
            }
        }
        false
    }

    /// `None` nếu dự án thoả `requires`; ngược lại là lý do luật không chạy.
    pub fn version_gap(&self, versions: &BTreeMap<String, String>) -> Result<Option<String>> {
        for (component, c) in &self.def.requires {
            let Some(v) = versions.get(component) else {
                return Ok(Some(format!("chưa biết version {component} (cần {c})")));
            };
            if !crate::version::satisfies(v, c)
                .with_context(|| format!("versions.{component} trong .aiguard.yml"))?
            {
                return Ok(Some(format!("{component} {v} không thoả {c}")));
            }
        }
        Ok(None)
    }

    /// Kiểm tra ví dụ `bad` phải khớp, `good` không được khớp. Ví dụ nhiều dòng: dòng cuối là dòng
    /// xét, các dòng trước là ngữ cảnh cho `not_before`.
    pub fn verify_examples(&self) -> Result<()> {
        let as_comment = self.def.scope == Scope::Comment;
        let hit = |example: &str| {
            let lines: Vec<&str> = example.lines().collect();
            if self.not_after.is_some() {
                let (first, below) = lines.split_first().unwrap_or((&"", &[]));
                return self.matches_line(first, as_comment) && !self.excused_after(below);
            }
            let (last, above) = lines.split_last().unwrap_or((&"", &[]));
            self.matches_line(last, as_comment) && !self.excused_by(above)
        };
        for bad in &self.def.examples.bad {
            if !hit(bad) {
                bail!("luật `{}`: ví dụ bad không bị bắt: {bad}", self.def.id);
            }
        }
        for good in &self.def.examples.good {
            if hit(good) {
                bail!("luật `{}`: ví dụ good bị bắt nhầm: {good}", self.def.id);
            }
        }
        Ok(())
    }
}

/// Số dòng phía trên mà `not_before` xét (comment nhiều dòng / attribute giữa comment và dòng vi phạm).
pub const CONTEXT_LINES: usize = 3;

/// Số dòng phía dưới mà `not_after` xét.
pub const CONTEXT_LINES_AFTER: usize = 6;

pub fn parse_file(text: &str, origin: &str) -> Result<Vec<Rule>> {
    let file: RuleFile = serde_yaml::from_str(crate::config::strip_bom(text))
        .with_context(|| format!("YAML luật hỏng: {origin}"))?;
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
    fn not_before_xet_cac_dong_phia_tren() {
        let r = &parse_file(
            "rules:\n  - id: x\n    pattern: 'unsafe \\{'\n    not_before: 'SAFETY:'\n    message: m\n    examples:\n      bad: [\"let a = 1;\\nunsafe {\"]\n      good: [\"// SAFETY: con trỏ hợp lệ\\n#[inline]\\nunsafe {\"]\n",
            "t",
        )
        .unwrap()[0];
        r.verify_examples().unwrap();
        assert!(r.excused_by(&["// SAFETY: a", "x", "y"]));
        assert!(!r.excused_by(&["// SAFETY: a", "x", "y", "z"]));
    }

    #[test]
    fn truong_la_bao_loi() {
        assert!(parse_file("rules:\n  - id: x\n    patern: a\n    message: m\n", "t").is_err());
    }
}
