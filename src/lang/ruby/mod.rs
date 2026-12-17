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
    let gem = |name: &str| capture(root, "Gemfile.lock", &format!(r"(?m)^    {name} \(([0-9.]+)\)"));
    let rails = gem("rails")?;
    // Có linter trong bundle thì bật luật cùng loại: `ruby.ccru.*` chặn (cứng trong gem, CI fail),
    // `ruby.rubocop.*` cảnh báo (dự án có thể đã tắt cop đó trong `.rubocop.yml`).
    let rubocop = gem("rubocop")?;
    let ccru = gem("ccru")?;
    Ok([
        ("ruby", ruby),
        ("rails", rails),
        ("rubocop", rubocop),
        ("ccru", ccru),
    ]
        .into_iter()
        .filter_map(|(k, v)| v.map(|v| (k, v)))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doc_version_ruby_rails_va_linter() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(".ruby-version"), "2.1.5\n").unwrap();
        std::fs::write(
            d.path().join("Gemfile.lock"),
            "GEM\n  specs:\n    ccru (0.1.7)\n      rubocop (>= 0.5, < 2.0)\n    rails (3.2.22)\n    rubocop (0.35.1)\n",
        )
        .unwrap();
        let v = detect_versions(d.path()).unwrap();
        assert_eq!(
            v,
            vec![
                ("ruby", "2.1.5".to_string()),
                ("rails", "3.2.22".to_string()),
                ("rubocop", "0.35.1".to_string()),
                ("ccru", "0.1.7".to_string()),
            ]
        );
    }
}
