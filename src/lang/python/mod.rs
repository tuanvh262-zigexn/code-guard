//! Module Python.

use super::{Language, Module, capture, clean_version, read};
use anyhow::{Context, Result};
use regex::Regex;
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
    let mut out: Vec<(&'static str, String)> = v.map(|v| ("python", v)).into_iter().collect();
    out.extend(detect_lint_tools(root)?);
    Ok(out)
}

/// Tool lint dự án dùng, để luật `requires: {ruff: ">=0"}` chỉ chạy khi CI của dự án cũng chạy tool đó.
const LINT_TOOLS: &[&str] = &["ruff", "flake8", "pylint", "mypy", "bandit"];

/// File riêng của tool: có file là dự án dùng tool (version chưa biết = "0").
const TOOL_FILES: &[(&str, &str)] = &[
    ("ruff", "ruff.toml"),
    ("ruff", ".ruff.toml"),
    ("flake8", ".flake8"),
    ("pylint", ".pylintrc"),
    ("pylint", "pylintrc"),
    ("mypy", "mypy.ini"),
    ("mypy", ".mypy.ini"),
    ("bandit", ".bandit"),
];

/// Tìm tool lint trong file khai báo (pyproject.toml, setup.cfg, tox.ini, requirements*.txt,
/// .pre-commit-config.yaml) và file cấu hình riêng. Version lấy từ chỗ ghim nếu có, không thì "0".
fn detect_lint_tools(root: &Path) -> Result<Vec<(&'static str, String)>> {
    let mut texts = Vec::new();
    for f in ["pyproject.toml", "setup.cfg", "tox.ini", ".pre-commit-config.yaml"] {
        texts.extend(read(root, f)?);
    }
    let mut reqs: Vec<String> = match std::fs::read_dir(root) {
        Ok(d) => d
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with("requirements") && n.ends_with(".txt"))
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).with_context(|| format!("đọc {}", root.display())),
    };
    reqs.sort();
    for f in reqs {
        texts.extend(read(root, &f)?);
    }
    let mut out = Vec::new();
    for tool in LINT_TOOLS {
        let mut found = TOOL_FILES
            .iter()
            .any(|(t, f)| t == tool && root.join(f).is_file())
            .then(|| "0".to_string());
        // Ruff trong pre-commit đi qua repo `ruff-pre-commit`.
        let names: &[&str] = if *tool == "ruff" { &["ruff", "ruff-pre-commit"] } else { std::slice::from_ref(tool) };
        for (t, name) in texts.iter().flat_map(|t| names.iter().map(move |n| (t, n))) {
            if let Some(v) = tool_version(t, name) {
                // Ưu tiên version ghim cụ thể hơn "0".
                if found.as_deref().is_none_or(|f| f == "0") {
                    found = Some(v);
                }
            }
        }
        if let Some(v) = found {
            out.push((*tool, v));
        }
    }
    Ok(out)
}

/// `Some(version)` nếu `text` nhắc tới gói / mục cấu hình `tool` (`ruff>=0.4`, `ruff = "^0.4"`,
/// `[tool.ruff]`, `[flake8]`, repo pre-commit kèm `rev:`); version là "0" khi không ghim.
fn tool_version(text: &str, tool: &str) -> Option<String> {
    // Trước tên: đầu dòng, khoảng trắng, nháy, `[`, `.`, `/`, `-` (mirrors-mypy); sau tên không được
    // là chữ / số / `-` / `_` (loại flake8-bugbear, ruffle, pylint-django...).
    let re = Regex::new(&format!(
        r#"(?mi)(?:^|[\s"',\[./-])(?P<name>{})(?:\[[^\]]*\])?(?:$|[^\w-])"#,
        regex::escape(tool)
    ))
    .expect("regex tên tool hợp lệ");
    let name = re.captures(text)?.name("name")?;
    let line_start = text[..name.start()].rfind('\n').map_or(0, |i| i + 1);
    let mut lines = text[line_start..].lines();
    let line = lines.next().unwrap_or("");
    let after = &text[name.end()..];
    let after = after.lines().next().unwrap_or("");
    let pinned = if line.trim_start().trim_start_matches("- ").starts_with("repo:") {
        // Repo pre-commit: version ở dòng `rev:` ngay sau.
        lines
            .take(2)
            .find_map(|l| l.trim().strip_prefix("rev:").map(rev_version))
            .flatten()
    } else {
        // Chỉ nhận version ngay sau dấu so sánh / gán, không lấy số ở phần khác của dòng.
        let spec = after
            .trim_start_matches(|c: char| c == ']' || c == '"' || c == '\'' || c.is_whitespace());
        let spec = spec.strip_prefix('[').map_or(spec, |s| s.split_once(']').map_or(s, |(_, r)| r));
        spec.trim_start()
            .starts_with(['=', '>', '<', '~', '^', '!'])
            .then(|| clean_version(spec))
            .flatten()
    };
    Some(pinned.unwrap_or_else(|| "0".to_string()))
}

/// `rev:` của pre-commit: chỉ nhận tag dạng version (`v0.6.2`, `7.1.0`); hash commit -> `None`.
fn rev_version(raw: &str) -> Option<String> {
    let tok = raw.split_whitespace().next()?.trim_matches(['"', '\'']);
    let tok = tok.strip_prefix('v').unwrap_or(tok);
    tok.split('.')
        .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        .then(|| tok.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tim_tool_lint() {
        assert_eq!(tool_version("ruff>=0.4.1\n", "ruff").as_deref(), Some("0.4.1"));
        assert_eq!(tool_version("[tool.poetry.dev-dependencies]\nruff = \"^0.5\"\n", "ruff").as_deref(), Some("0.5"));
        assert_eq!(tool_version("[tool.ruff]\nline-length = 100\n", "ruff").as_deref(), Some("0"));
        assert_eq!(tool_version("dev = [\"mypy==1.10.0\", \"pytest\"]", "mypy").as_deref(), Some("1.10.0"));
        assert_eq!(tool_version("[flake8]\nmax-line-length = 120\n", "flake8").as_deref(), Some("0"));
        let pc = "  - repo: https://github.com/astral-sh/ruff-pre-commit\n    rev: v0.6.2\n";
        assert_eq!(tool_version(pc, "ruff"), None, "ruff-pre-commit không phải tên ruff đứng riêng");
        assert_eq!(tool_version(pc, "ruff-pre-commit").as_deref(), Some("0.6.2"));
        let hash = "  - repo: https://github.com/astral-sh/ruff-pre-commit\n    rev: cb8c523fd48  # frozen: v0.16.0\n";
        assert_eq!(tool_version(hash, "ruff-pre-commit").as_deref(), Some("0"));
        assert_eq!(tool_version("ruff[format]>=0.3\n", "ruff").as_deref(), Some("0.3"));
        assert_eq!(tool_version("pylint 3.1 # comment\n", "pylint").as_deref(), Some("0"));
        assert_eq!(
            tool_version("  - repo: https://github.com/pycqa/flake8\n    rev: 7.1.0\n", "flake8").as_deref(),
            Some("7.1.0")
        );
        assert_eq!(tool_version("flake8-bugbear==24.1\npylint-django\n", "flake8"), None);
        assert_eq!(tool_version("flake8-bugbear==24.1\npylint-django\n", "pylint"), None);
        assert_eq!(tool_version("ruffus==2.8\n", "ruff"), None);
    }

    #[test]
    fn detect_versions_doc_ca_file_rieng() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("requirements-dev.txt"), "bandit==1.7.9\nruff\n").unwrap();
        std::fs::write(d.path().join("mypy.ini"), "[mypy]\n").unwrap();
        std::fs::write(d.path().join("pyproject.toml"), "requires-python = \">=3.11\"\n").unwrap();
        let v: std::collections::BTreeMap<_, _> = detect_versions(d.path()).unwrap().into_iter().collect();
        assert_eq!(v.get("python").map(String::as_str), Some("3.11"));
        assert_eq!(v.get("ruff").map(String::as_str), Some("0"));
        assert_eq!(v.get("bandit").map(String::as_str), Some("1.7.9"));
        assert_eq!(v.get("mypy").map(String::as_str), Some("0"));
        assert!(!v.contains_key("pylint"));
    }
}
