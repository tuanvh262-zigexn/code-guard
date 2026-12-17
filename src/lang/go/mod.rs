//! Module Go.

use super::{Language, Module, capture, read};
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

/// File cấu hình golangci-lint (có file = dự án chạy golangci-lint trong CI).
const GOLANGCI_CONFIGS: &[&str] = &[".golangci.yml", ".golangci.yaml", ".golangci.toml", ".golangci.json"];

fn detect_versions(root: &Path) -> Result<Vec<(&'static str, String)>> {
    let mut out = Vec::new();
    if let Some(v) = capture(root, "go.mod", r"(?m)^go\s+([0-9.]+)")? {
        out.push(("go", v));
    }
    if let Some(v) = golangci_version(root)? {
        out.push(("golangci-lint", v));
    }
    Ok(out)
}

/// Version golangci-lint: ghi trong go.mod (require / tool, kể cả tools.go) nếu có; không thì
/// `version: "2"` của file cấu hình v2; chỉ có file cấu hình thì "0" (có dùng, chưa rõ bản).
fn golangci_version(root: &Path) -> Result<Option<String>> {
    let pinned = capture(
        root,
        "go.mod",
        r"(?m)github\.com/golangci/golangci-lint(?:/v[0-9]+)?(?:/cmd/golangci-lint)?\s+v([0-9][0-9.]*)",
    )?;
    if pinned.is_some() {
        return Ok(pinned);
    }
    let config_version = regex::Regex::new(r#"(?m)^\s*"?version"?\s*[:=]\s*["']?([0-9]+)"#)
        .expect("regex cố định");
    for f in GOLANGCI_CONFIGS {
        if let Some(text) = read(root, f)? {
            let v = config_version
                .captures(&text)
                .map(|c| c[1].to_string());
            return Ok(Some(v.unwrap_or_else(|| "0".into())));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doc_version_go_va_golangci() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("go.mod"), "module x\n\ngo 1.22\n").unwrap();
        assert_eq!(detect_versions(d.path()).unwrap(), vec![("go", "1.22".to_string())]);
        std::fs::write(d.path().join(".golangci.yml"), "linters:\n  enable: [gosec]\n").unwrap();
        assert_eq!(detect_versions(d.path()).unwrap()[1], ("golangci-lint", "0".to_string()));
        std::fs::write(d.path().join(".golangci.yml"), "version: \"2\"\n").unwrap();
        assert_eq!(detect_versions(d.path()).unwrap()[1].1, "2");
        std::fs::write(
            d.path().join("go.mod"),
            "module x\n\ngo 1.22\n\nrequire github.com/golangci/golangci-lint v1.61.0 // indirect\n",
        )
        .unwrap();
        assert_eq!(detect_versions(d.path()).unwrap()[1].1, "1.61.0");
    }
}
