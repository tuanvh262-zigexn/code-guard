//! Module PHP.

use super::{Language, Module, json_dep, read_json};
use anyhow::Result;
use std::path::Path;

pub static MODULE: Module = Module {
    id: "php",
    rule_prefix: "php",
    languages: &[Language {
        id: "php",
        extensions: &["php"],
        filenames: &[],
        line_comments: &["//", "#"],
        test_globs: &["**/tests/**/*Test.php", "**/*Test.php"],
        symbols: r"^\s*(?:(?:abstract|final|public|private|protected|static|readonly)\s+)*(?:function|class|interface|trait|enum)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)",
    }],
    rules: include_str!("rules.yml"),
    detect_versions,
};

fn detect_versions(root: &Path) -> Result<Vec<(&'static str, String)>> {
    let Some(c) = read_json(root, "composer.json")? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    if let Some(v) = json_dep(&c, &["require"], "php") {
        out.push(("php", v));
    }
    if let Some(v) = json_dep(&c, &["require"], "laravel/framework") {
        out.push(("laravel", v));
    }
    Ok(out)
}
