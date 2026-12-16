//! Module PHP.

use super::{Language, Module, json_dep};
use std::path::Path;

pub static MODULE: Module = Module {
    id: "php",
    languages: &[Language {
        id: "php",
        extensions: &["php"],
        filenames: &[],
        line_comments: &["//", "#"],
        test_globs: &["**/tests/**/*Test.php", "**/*Test.php"],
    }],
    rules: include_str!("rules.yml"),
    analyzers: Vec::new,
    detect_versions,
};

fn detect_versions(root: &Path) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    if let Some(v) = json_dep(root, "composer.json", &["require"], "php") {
        out.push(("php", v));
    }
    if let Some(v) = json_dep(root, "composer.json", &["require"], "laravel/framework") {
        out.push(("laravel", v));
    }
    out
}
