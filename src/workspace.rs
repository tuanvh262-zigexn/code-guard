//! Workspace: thư mục con có ngôn ngữ / version riêng (monorepo). Gốc repo luôn là một workspace.

use crate::config::{Config, inside_repo};
use crate::lang::{self, Module};
use crate::rule::Rule;
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;

pub struct Workspace {
    /// Rỗng = gốc repo.
    pub path: String,
    pub modules: Vec<&'static str>,
    pub versions: BTreeMap<String, String>,
    /// Chỉ số trong `Engine::rules` của các luật chạy ở workspace này.
    pub active: Vec<usize>,
    /// Luật không chạy vì version không khớp / chưa biết: (id, lý do).
    pub skipped: Vec<(String, String)>,
}

impl Workspace {
    pub fn label(&self) -> &str {
        if self.path.is_empty() {
            "(gốc)"
        } else {
            &self.path
        }
    }

    pub fn contains(&self, rel: &str) -> bool {
        self.path.is_empty()
            || rel == self.path
            || rel
                .strip_prefix(&self.path)
                .is_some_and(|r| r.starts_with('/'))
    }
}

/// Module, version của một workspace trước khi gán luật.
pub struct Spec {
    pub path: String,
    pub modules: Vec<&'static Module>,
    pub versions: BTreeMap<String, String>,
}

fn resolve_modules(ids: Option<&Vec<String>>) -> Result<Vec<&'static Module>> {
    match ids {
        None => Ok(lang::modules().to_vec()),
        Some(ids) => ids.iter().map(|id| lang::module_or_err(id)).collect(),
    }
}

/// Đọc gốc + `workspaces:` trong cấu hình. Path sai / trùng / module không có là lỗi.
pub fn specs(cfg: &Config) -> Result<Vec<Spec>> {
    let mut out = vec![Spec {
        path: String::new(),
        modules: resolve_modules(cfg.languages.as_ref())?,
        versions: cfg.versions.clone(),
    }];
    for w in &cfg.workspaces {
        let path = inside_repo(&w.path, "workspaces")?;
        if out.iter().any(|s| s.path == path) {
            bail!("workspaces: trùng path `{path}`");
        }
        let modules = resolve_modules(w.languages.as_ref().or(cfg.languages.as_ref()))
            .with_context(|| format!("workspace `{path}`"))?;
        let mut versions = cfg.versions.clone();
        versions.extend(w.versions.clone());
        out.push(Spec {
            path,
            modules,
            versions,
        });
    }
    Ok(out)
}

/// Gán luật cho từng workspace; trả về danh sách xếp sâu trước, gốc cuối.
pub fn build(specs: Vec<Spec>, rules: &[Rule]) -> Result<Vec<Workspace>> {
    let mut out = Vec::new();
    for s in specs {
        let ids: Vec<&'static str> = s.modules.iter().map(|m| m.id).collect();
        let (mut active, mut skipped) = (Vec::new(), Vec::new());
        for (i, r) in rules.iter().enumerate() {
            // Luật của module chỉ chạy ở workspace bật module đó.
            if lang::module(&r.origin).is_some() && !ids.contains(&r.origin.as_str()) {
                continue;
            }
            match r
                .version_gap(&s.versions)
                .with_context(|| format!("workspace `{}`", s.path))?
            {
                None => active.push(i),
                Some(why) => skipped.push((r.def.id.clone(), why)),
            }
        }
        out.push(Workspace {
            path: s.path,
            modules: ids,
            versions: s.versions,
            active,
            skipped,
        });
    }
    out.sort_by_key(|w| std::cmp::Reverse(w.path.len()));
    Ok(out)
}
