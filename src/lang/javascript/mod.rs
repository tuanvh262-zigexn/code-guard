//! Module JavaScript / TypeScript / Vue.

use super::{Language, Module, clean_version, json_dep, read, read_json};
use anyhow::Result;
use std::path::Path;

const TESTS: &[&str] = &["**/*.test.*", "**/*.spec.*", "**/__tests__/**"];
const SYMBOLS: &str = r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\*?|class|interface|type|enum|const|let)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)";

pub static MODULE: Module = Module {
    id: "javascript",
    rule_prefix: "js",
    languages: &[
        Language {
            id: "javascript",
            extensions: &["js", "jsx", "mjs", "cjs"],
            filenames: &[],
            line_comments: &["//"],
            test_globs: TESTS,
            symbols: SYMBOLS,
        },
        Language {
            id: "typescript",
            extensions: &["ts", "tsx", "mts", "cts"],
            filenames: &[],
            line_comments: &["//"],
            test_globs: TESTS,
            symbols: SYMBOLS,
        },
        Language {
            id: "vue",
            extensions: &["vue", "svelte"],
            filenames: &[],
            line_comments: &["//"],
            test_globs: TESTS,
            symbols: SYMBOLS,
        },
    ],
    rules: include_str!("rules.yml"),
    detect_versions,
};

fn detect_versions(root: &Path) -> Result<Vec<(&'static str, String)>> {
    const DEPS: &[&str] = &["dependencies", "devDependencies"];
    let pkg = read_json(root, "package.json")?;
    let mut node = None;
    for f in [".nvmrc", ".node-version"] {
        if node.is_none() {
            node = read(root, f)?.and_then(|s| clean_version(&s));
        }
    }
    if node.is_none() {
        node = pkg
            .as_ref()
            .and_then(|v| v.get("engines")?.get("node")?.as_str())
            .and_then(clean_version);
    }
    let mut out: Vec<(&'static str, String)> = node.map(|v| ("node", v)).into_iter().collect();
    if let Some(pkg) = &pkg {
        for name in ["typescript", "vue", "react", "next"] {
            if let Some(v) = json_dep(pkg, DEPS, name) {
                out.push((name, v));
            }
        }
    }
    Ok(out)
}
