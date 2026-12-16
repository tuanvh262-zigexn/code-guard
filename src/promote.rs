//! Biến một lỗi bắt được khi review thành luật vĩnh viễn (`.codeguard/rules/promoted.yml`).

use crate::engine::Engine;
use crate::rule::{Rule, RuleDef, RuleFile, Stage};
use anyhow::{Context, Result, bail};
use serde::Serialize;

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

pub fn promote(engine: &Engine, def: RuleDef, dry_run: bool) -> Result<Outcome> {
    if def.examples.bad.is_empty() {
        bail!("cần ít nhất một ví dụ bad (dòng code vi phạm đã bắt được khi review)");
    }
    let rel_file = format!(
        "{}/{PROMOTED_FILE}",
        engine.cfg.rules_dir.trim_end_matches('/')
    );
    if let Some(existing) = engine.rules.iter().find(|r| r.def.id == def.id) {
        if existing.origin != rel_file {
            bail!("id `{}` đã có ở {}; chọn id khác", def.id, existing.origin);
        }
    }
    let rule = Rule::compile(def.clone(), &rel_file)?;
    rule.verify_examples()?;

    let hits = engine.scan_all_with(&[&rule], Stage::Ci);
    let samples = hits
        .iter()
        .take(15)
        .map(|f| format!("{}:{} {}", f.file, f.line, f.snippet))
        .collect();
    let mut outcome = Outcome {
        rule_id: def.id.clone(),
        saved_to: None,
        existing_matches: hits.len(),
        samples,
    };
    if dry_run {
        return Ok(outcome);
    }

    let path = engine.root.join(&rel_file);
    let mut file: RuleFile = if path.exists() {
        serde_yaml::from_str(&std::fs::read_to_string(&path)?)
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
        format!("# Luật sinh từ lỗi review (codeguard promote). Sửa tay được.\n{body}"),
    )?;
    outcome.saved_to = Some(rel_file);
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::Examples;

    fn def(id: &str, bad: &str) -> RuleDef {
        serde_yaml::from_str::<RuleDef>(&format!("id: {id}\npattern: '\\baxios\\.get\\('\nmessage: Dùng apiClient\nlanguages: [javascript]\n"))
            .map(|mut d| {
                d.examples = Examples { bad: vec![bad.into()], good: vec!["apiClient.get(url)".into()] };
                d
            })
            .unwrap()
    }

    #[test]
    fn promote_ghi_file_va_chay_thu() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("src")).unwrap();
        std::fs::write(d.path().join("src/a.js"), "axios.get(u)\n").unwrap();
        let e = Engine::load(d.path()).unwrap();
        let o = promote(&e, def("project.no-axios", "axios.get(url)"), true).unwrap();
        assert_eq!((o.existing_matches, o.saved_to), (1, None));
        promote(&e, def("project.no-axios", "axios.get(url)"), false).unwrap();
        let e = Engine::load(d.path()).unwrap();
        assert!(e.rules.iter().any(|r| r.def.id == "project.no-axios"));
        // Ghi đè lại được luật đã promote, nhưng không được đè luật có sẵn.
        promote(&e, def("project.no-axios", "axios.get(x)"), false).unwrap();
        assert!(promote(&e, def("ruby.rescue-nil", "axios.get(x)"), true).is_err());
        // Ví dụ bad không khớp thì từ chối.
        assert!(promote(&e, def("project.y", "fetch(url)"), true).is_err());
    }
}
