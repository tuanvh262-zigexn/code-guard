//! Module Go.

use super::{Language, Module, capture};
use anyhow::Result;
use std::path::Path;

pub static MODULE: Module = Module {
    id: "go",
    rule_prefix: "go",
    languages: &[Language {
        id: "go",
        extensions: &["go"],
        filenames: &[],
        line_comments: &["//"],
        test_globs: &["**/*_test.go", "*_test.go"],
        symbols: r"^(?:func\s+(?:\([^)]*\)\s*)?|type\s+)(?P<name>[A-Za-z_][A-Za-z0-9_]*)",
    }],
    rules: include_str!("rules.yml"),
    detect_versions,
};

fn detect_versions(root: &Path) -> Result<Vec<(&'static str, String)>> {
    Ok(capture(root, "go.mod", r"(?m)^go\s+([0-9.]+)")?
        .map(|v| ("go", v))
        .into_iter()
        .collect())
}
