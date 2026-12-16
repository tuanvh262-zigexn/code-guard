//! Module Python.

use super::{Language, Module, capture, clean_version, read};
use std::path::Path;

pub static MODULE: Module = Module {
    id: "python",
    languages: &[Language {
        id: "python",
        extensions: &["py"],
        filenames: &[],
        line_comments: &["#"],
        test_globs: &[
            "**/test_*.py",
            "**/*_test.py",
            "**/tests/**/*.py",
            "test_*.py",
        ],
    }],
    rules: include_str!("rules.yml"),
    analyzers: Vec::new,
    detect_versions,
};

fn detect_versions(root: &Path) -> Vec<(&'static str, String)> {
    read(root, ".python-version")
        .and_then(|s| clean_version(&s))
        .or_else(|| {
            capture(root, "pyproject.toml", r#"requires-python\s*=\s*"([^"]+)""#)
                .and_then(|v| clean_version(&v))
        })
        .map(|v| ("python", v))
        .into_iter()
        .collect()
}
