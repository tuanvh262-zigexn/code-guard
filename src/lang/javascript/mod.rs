//! Module JavaScript / TypeScript / Vue.

use super::{Language, Module, clean_version, json_dep, read};
use std::path::Path;

const TESTS: &[&str] = &["**/*.test.*", "**/*.spec.*", "**/__tests__/**"];

pub static MODULE: Module = Module {
    id: "javascript",
    languages: &[
        Language {
            id: "javascript",
            extensions: &["js", "jsx", "mjs", "cjs"],
            filenames: &[],
            line_comments: &["//"],
            test_globs: TESTS,
        },
        Language {
            id: "typescript",
            extensions: &["ts", "tsx", "mts", "cts"],
            filenames: &[],
            line_comments: &["//"],
            test_globs: TESTS,
        },
        Language {
            id: "vue",
            extensions: &["vue", "svelte"],
            filenames: &[],
            line_comments: &["//"],
            test_globs: TESTS,
        },
    ],
    rules: include_str!("rules.yml"),
    analyzers: Vec::new,
    detect_versions,
};

fn detect_versions(root: &Path) -> Vec<(&'static str, String)> {
    const DEPS: &[&str] = &["dependencies", "devDependencies"];
    let node = read(root, ".nvmrc")
        .or_else(|| read(root, ".node-version"))
        .and_then(|s| clean_version(&s))
        .or_else(|| {
            let v: serde_json::Value = serde_json::from_str(&read(root, "package.json")?).ok()?;
            v.get("engines")?
                .get("node")?
                .as_str()
                .and_then(clean_version)
        });
    let mut out: Vec<(&'static str, String)> = node.map(|v| ("node", v)).into_iter().collect();
    for name in ["typescript", "vue", "react", "next"] {
        if let Some(v) = json_dep(root, "package.json", DEPS, name) {
            out.push((name, v));
        }
    }
    out
}
