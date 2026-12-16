//! Module Python.

use super::{Language, Module, capture, clean_version, read};
use anyhow::Result;
use std::path::Path;

pub static MODULE: Module = Module {
    id: "python",
    rule_prefix: "py",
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
        symbols: r"^\s*(?:async\s+)?(?:def|class)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)",
    }],
    rules: include_str!("rules.yml"),
    detect_versions,
};

fn detect_versions(root: &Path) -> Result<Vec<(&'static str, String)>> {
    let v = match read(root, ".python-version")? {
        Some(s) => clean_version(&s),
        None => capture(root, "pyproject.toml", r#"requires-python\s*=\s*"([^"]+)""#)?
            .and_then(|v| clean_version(&v)),
    };
    Ok(v.map(|v| ("python", v)).into_iter().collect())
}
