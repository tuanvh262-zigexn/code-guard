//! Biến một lỗi bắt được khi review thành luật vĩnh viễn (`<rules_dir>/promoted.yml`).

use crate::engine::Engine;
use crate::finding::Severity;
use crate::rule::{Examples, FileKind, Rule, RuleDef, RuleFile, Scope, Stage};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

pub const PROMOTED_FILE: &str = "promoted.yml";

#[derive(Debug, Serialize)]
pub struct Outcome {
    pub rule_id: String,
    /// `None` khi chạy thử (dry run).
    pub saved_to: Option<String>,
    /// Số chỗ trong repo đang khớp luật mới (để soát bắt nhầm).
    pub existing_matches: usize,
    pub samples: Vec<String>,
}

/// Ai gọi promote: người (CLI) được sửa luật đã có; AI (MCP) chỉ được thêm luật mới.
#[derive(Clone, Copy, PartialEq)]
pub enum Caller {
    User,
    Agent,
}

/// Luật mới với các trường mặc định; người gọi điền phần còn lại.
pub fn new_def(id: String, pattern: String, message: String) -> RuleDef {
    RuleDef {
        id,
        severity: Severity::Error,
        category: "convention".into(),
        languages: vec!["*".into()],
        paths: Vec::new(),
        exclude: Vec::new(),
        files: FileKind::All,
        scope: Scope::Code,
        stages: vec![Stage::Edit, Stage::Session, Stage::Commit, Stage::Ci],
        pattern,
        not_pattern: None,
        not_before: None,
        not_after: None,
        message,
        fix: None,
        examples: Examples::default(),
        requires: BTreeMap::new(),
    }
}

fn strings(a: &Value, key: &str) -> Result<Vec<String>> {
    match a.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|x| {
                x.as_str()
                    .map(String::from)
                    .with_context(|| format!("`{key}` chỉ chứa chuỗi"))
            })
            .collect(),
        Some(_) => bail!("`{key}` phải là mảng chuỗi"),
    }
}

fn opt_str(a: &Value, key: &str) -> Result<Option<String>> {
    match a.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => bail!("`{key}` phải là chuỗi"),
    }
}

fn enum_arg<T: serde::de::DeserializeOwned>(a: &Value, key: &str, default: T) -> Result<T> {
    match a.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(x) => serde_json::from_value(x.clone())
            .with_context(|| format!("giá trị `{key}` không hợp lệ")),
    }
}

/// Đọc tham số JSON của tool MCP `aiguard_promote_rule`. Sai kiểu là lỗi, không bỏ qua âm thầm.
pub fn def_from_json(a: &Value) -> Result<RuleDef> {
    let req = |k: &str| {
        opt_str(a, k)?
            .filter(|s| !s.is_empty())
            .with_context(|| format!("thiếu `{k}`"))
    };
    let mut def = new_def(req("id")?, req("pattern")?, req("message")?);
    def.severity = enum_arg(a, "severity", Severity::Error)?;
    let languages = strings(a, "languages")?;
    if !languages.is_empty() {
        def.languages = languages;
    }
    def.paths = strings(a, "paths")?;
    def.exclude = strings(a, "exclude")?;
    def.files = enum_arg(a, "files", FileKind::All)?;
    def.scope = enum_arg(a, "scope", Scope::Code)?;
    def.not_pattern = opt_str(a, "not_pattern")?;
    def.fix = opt_str(a, "fix")?;
    def.examples = Examples {
        bad: strings(a, "bad_examples")?,
        good: strings(a, "good_examples")?,
    };
    def.requires = enum_arg(a, "requires", BTreeMap::new())
        .context("`requires` phải là object {tên: \"điều kiện\"}")?;
    Ok(def)
}

pub fn promote(engine: &Engine, def: RuleDef, dry_run: bool, caller: Caller) -> Result<Outcome> {
    if def.examples.bad.is_empty() {
        bail!("cần ít nhất một ví dụ bad (dòng code vi phạm đã bắt được khi review)");
    }
    let reserved = std::iter::once("universal")
        .chain(crate::lang::modules().iter().map(|m| m.rule_prefix))
        .find(|p| def.id.starts_with(&format!("{p}.")));
    if let Some(p) = reserved {
        bail!(
            "id `{}` dùng tiền tố `{p}.` của bộ luật có sẵn; luật dự án đặt dạng `project.<nhóm>.<tên>`",
            def.id
        );
    }
    let rel_file = format!(
        "{}/{PROMOTED_FILE}",
        engine.cfg.rules_dir.trim_end_matches('/')
    );
    if let Some(existing) = engine.rules.iter().find(|r| r.def.id == def.id) {
        if existing.origin != rel_file {
            bail!("id `{}` đã có ở {}; chọn id khác", def.id, existing.origin);
        }
        if caller == Caller::Agent {
            bail!(
                "id `{}` đã có trong {rel_file}. AI chỉ được thêm luật mới; sửa luật cũ là việc của người dùng (`aiguard promote` trên terminal).",
                def.id
            );
        }
    }
    let rule = Rule::compile(def.clone(), &rel_file)?;
    rule.verify_examples()?;

    let hits = engine.scan_all_with(Some(&[&rule]), Stage::Ci)?.findings;
    let mut outcome = Outcome {
        rule_id: def.id.clone(),
        saved_to: None,
        existing_matches: hits.len(),
        samples: hits
            .iter()
            .take(15)
            .map(|f| format!("{}:{} {}", f.file, f.line, f.snippet))
            .collect(),
    };
    if dry_run {
        return Ok(outcome);
    }

    let path = engine.cfg_home.join(&rel_file);
    let mut file: RuleFile = if path.exists() {
        serde_yaml::from_str(crate::config::strip_bom(&std::fs::read_to_string(&path)?))
            .with_context(|| format!("{rel_file} hỏng"))?
    } else {
        RuleFile::default()
    };
    match file.rules.iter_mut().find(|r| r.id == def.id) {
        Some(slot) => *slot = def,
        None => file.rules.push(def),
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let body = serde_yaml::to_string(&file)?;
    std::fs::write(
        &path,
        format!("# Luật sinh từ lỗi review (aiguard promote). Sửa tay được.\n{body}"),
    )?;
    outcome.saved_to = Some(rel_file);
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn def(id: &str, bad: &str) -> RuleDef {
        def_from_json(&json!({
            "id": id, "pattern": "\\baxios\\.get\\(", "message": "Dùng apiClient",
            "languages": ["javascript"], "bad_examples": [bad], "good_examples": ["apiClient.get(url)"],
        }))
        .unwrap()
    }

    #[test]
    fn promote_ghi_file_va_chay_thu() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("src")).unwrap();
        std::fs::write(d.path().join("src/a.js"), "axios.get(u)\n").unwrap();
        let e = Engine::load(d.path()).unwrap();
        let o = promote(
            &e,
            def("project.no-axios", "axios.get(url)"),
            true,
            Caller::Agent,
        )
        .unwrap();
        assert_eq!((o.existing_matches, o.saved_to), (1, None));
        promote(
            &e,
            def("project.no-axios", "axios.get(url)"),
            false,
            Caller::Agent,
        )
        .unwrap();
        let e = Engine::load(d.path()).unwrap();
        assert!(e.rules.iter().any(|r| r.def.id == "project.no-axios"));
        // AI không được ghi đè luật đã promote; người dùng thì được.
        assert!(
            promote(
                &e,
                def("project.no-axios", "axios.get(x)"),
                false,
                Caller::Agent
            )
            .is_err()
        );
        promote(
            &e,
            def("project.no-axios", "axios.get(x)"),
            false,
            Caller::User,
        )
        .unwrap();
        // Không ai được đè luật có sẵn.
        assert!(
            promote(
                &e,
                def("ruby.rescue-nil", "axios.get(x)"),
                true,
                Caller::User
            )
            .is_err()
        );
        // Ví dụ bad không khớp thì từ chối.
        assert!(promote(&e, def("project.y", "fetch(url)"), true, Caller::User).is_err());
    }

    #[test]
    fn tham_so_sai_kieu_bao_loi() {
        let base = json!({"id": "p.x", "pattern": "a", "message": "m", "bad_examples": ["a"]});
        for (k, v) in [
            ("requires", json!({"rails": 7})),
            ("languages", json!(["ruby", 1])),
            ("bad_examples", json!("a")),
            ("fix", json!(1)),
            ("severity", json!("fatal")),
        ] {
            let mut a = base.clone();
            a[k] = v;
            assert!(def_from_json(&a).is_err(), "{k}");
        }
        let mut a = base.clone();
        a["requires"] = json!({"rails": ">=7"});
        assert_eq!(def_from_json(&a).unwrap().requires["rails"], ">=7");
    }
}
