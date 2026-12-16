//! Module Go.

use super::{Language, Module, capture};
use std::path::Path;

pub static MODULE: Module = Module {
    id: "go",
    languages: &[Language {
        id: "go",
        extensions: &["go"],
        filenames: &[],
        line_comments: &["//"],
        test_globs: &["**/*_test.go", "*_test.go"],
    }],
    rules: include_str!("rules.yml"),
    analyzers: Vec::new,
    detect_versions,
};

fn detect_versions(root: &Path) -> Vec<(&'static str, String)> {
    capture(root, "go.mod", r"(?m)^go\s+([\d.]+)")
        .map(|v| ("go", v))
        .into_iter()
        .collect()
}
