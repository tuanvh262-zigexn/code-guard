//! Module Ruby / Rails.

use super::{Language, Module, capture, clean_version, read};
use anyhow::Result;
use std::path::Path;

pub static MODULE: Module = Module {
    id: "ruby",
    rule_prefix: "ruby",
    languages: &[
        Language {
            id: "ruby",
            extensions: &["rb", "rake", "gemspec", "ru", "jbuilder"],
            filenames: &["Gemfile", "Rakefile", "Guardfile", "Capfile"],
            line_comments: &["#"],
            test_globs: &[
                "spec/**/*_spec.rb",
                "**/spec/**/*_spec.rb",
                "test/**/*_test.rb",
                "**/test/**/*_test.rb",
            ],
            symbols: r"^\s*(?:class|module|def)\s+(?P<name>(?:self\.)?[A-Za-z_][A-Za-z0-9_:]*[?!=]?)",
        },
        Language {
            id: "erb",
            extensions: &["erb", "haml", "slim"],
            filenames: &[],
            line_comments: &[],
            test_globs: &[],
            symbols: "",
        },
    ],
    rules: include_str!("rules.yml"),
    detect_versions,
};

fn detect_versions(root: &Path) -> Result<Vec<(&'static str, String)>> {
    let ruby = match read(root, ".ruby-version")? {
        Some(s) => clean_version(s.lines().next().unwrap_or("")),
        None => None,
    };
    let ruby = match ruby {
        Some(v) => Some(v),
        None => match capture(root, "Gemfile.lock", r"RUBY VERSION\s+ruby ([0-9.]+)")? {
            Some(v) => Some(v),
            None => capture(root, "Gemfile", r#"(?m)^\s*ruby\s+["']([0-9.]+)"#)?,
        },
    };
    let rails = capture(root, "Gemfile.lock", r"(?m)^    rails \(([0-9.]+)\)")?;
    Ok([("ruby", ruby), ("rails", rails)]
        .into_iter()
        .filter_map(|(k, v)| v.map(|v| (k, v)))
        .collect())
}
