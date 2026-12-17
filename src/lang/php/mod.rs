//! Module PHP.

use super::{Language, Module, clean_version, json_dep, read_json};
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

/// Gói theo dõi: (tên trong `versions`, tên gói composer).
const PACKAGES: &[(&str, &str)] = &[
    ("laravel", "laravel/framework"),
    ("phpstan", "phpstan/phpstan"),
    ("psalm", "vimeo/psalm"),
    ("phpcs", "squizlabs/php_codesniffer"),
    ("php-cs-fixer", "friendsofphp/php-cs-fixer"),
    ("pint", "laravel/pint"),
];

/// Công cụ kiểm style (CI chặn khi sai PSR-12): có một trong số này thì bật luật `php.psr12.*`
/// qua khoá `php-style` (version của công cụ tìm thấy đầu tiên).
const STYLE_TOOLS: &[&str] = &["phpcs", "php-cs-fixer", "pint"];

fn detect_versions(root: &Path) -> Result<Vec<(&'static str, String)>> {
    let json = read_json(root, "composer.json")?;
    let lock = read_json(root, "composer.lock")?;
    let mut out = Vec::new();
    if let Some(v) = json
        .as_ref()
        .and_then(|c| json_dep(c, &["require"], "php"))
    {
        out.push(("php", v));
    }
    for (key, package) in PACKAGES {
        // Bản đã cài (composer.lock) chính xác hơn ràng buộc trong composer.json.
        let v = lock
            .as_ref()
            .and_then(|l| locked_version(l, package))
            .or_else(|| {
                json.as_ref()
                    .and_then(|c| json_dep(c, &["require", "require-dev"], package))
            });
        if let Some(v) = v {
            out.push((*key, v));
        }
    }
    if let Some((_, v)) = out.iter().find(|(k, _)| STYLE_TOOLS.contains(k)) {
        let v = v.clone();
        out.push(("php-style", v));
    }
    Ok(out)
}

/// Version của gói trong composer.lock (`packages` và `packages-dev`).
fn locked_version(lock: &serde_json::Value, package: &str) -> Option<String> {
    ["packages", "packages-dev"]
        .iter()
        .filter_map(|s| lock.get(s)?.as_array())
        .flatten()
        .find(|p| p.get("name").and_then(|n| n.as_str()) == Some(package))
        .and_then(|p| p.get("version")?.as_str())
        .and_then(clean_version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tim_version_php_va_cong_cu() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("composer.json"),
            r#"{"require":{"php":"^8.1","laravel/framework":"^10.0"},"require-dev":{"phpstan/phpstan":"^1.10","laravel/pint":"^1.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            d.path().join("composer.lock"),
            r#"{"packages":[{"name":"laravel/framework","version":"v10.48.4"}],"packages-dev":[{"name":"laravel/pint","version":"v1.13.7"}]}"#,
        )
        .unwrap();
        let v: std::collections::BTreeMap<_, _> = detect_versions(d.path()).unwrap().into_iter().collect();
        assert_eq!(v["php"], "8.1");
        assert_eq!(v["laravel"], "10.48.4");
        assert_eq!(v["phpstan"], "1.10");
        assert_eq!(v["pint"], "1.13.7");
        assert_eq!(v["php-style"], "1.13.7");
        assert!(!v.contains_key("psalm"));
    }

    #[test]
    fn composer_lock_hong_la_loi() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("composer.json"), "{}").unwrap();
        std::fs::write(d.path().join("composer.lock"), "{").unwrap();
        assert!(detect_versions(d.path()).is_err());
    }
}
