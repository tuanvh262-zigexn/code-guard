//! Module Ruby / Rails. Hiện có bộ luật regex; bộ phân tích AST (tree-sitter-ruby) sẽ thêm ở đây.

use super::{Language, Module, capture, clean_version, read};
use std::path::Path;

pub static MODULE: Module = Module {
    id: "ruby",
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
        },
        Language {
            id: "erb",
            extensions: &["erb", "haml", "slim"],
            filenames: &[],
            line_comments: &[],
            test_globs: &[],
        },
    ],
    rules: include_str!("rules.yml"),
    analyzers: Vec::new,
    detect_versions,
};

fn detect_versions(root: &Path) -> Vec<(&'static str, String)> {
    let ruby = read(root, ".ruby-version")
        .and_then(|s| clean_version(s.lines().next().unwrap_or("")))
        .or_else(|| capture(root, "Gemfile.lock", r"RUBY VERSION\s+ruby ([\d.]+)"))
        .or_else(|| capture(root, "Gemfile", r#"(?m)^\s*ruby\s+["']([\d.]+)"#));
    let rails = capture(root, "Gemfile.lock", r"(?m)^    rails \(([\d.]+)\)");
    [("ruby", ruby), ("rails", rails)]
        .into_iter()
        .filter_map(|(k, v)| v.map(|v| (k, v)))
        .collect()
}
