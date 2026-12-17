//! Module Rust.
//!
//! Version đọc từ file của dự án (không chạy `cargo` / `rustc`):
//! - `rust`: `rust-version` (MSRV) của package, kể cả `rust-version.workspace = true` lấy từ
//!   `[workspace.package]` của Cargo.toml workspace gần nhất phía trên; không ghi thì version trong
//!   `rust-toolchain.toml` / `rust-toolchain` (`channel = "1.89.0"`; `stable` / `nightly` không phải
//!   version nên không ghi). Code phải biên dịch được ở MSRV nên MSRV được ưu tiên.
//! - `edition`: `edition` của package / `[workspace.package]`; Cargo.toml không ghi edition thì cargo
//!   dùng 2015, ở đây cũng vậy.
//!
//! Cargo.toml / rust-toolchain.toml sai cú pháp TOML (mức dòng: header, `key = value`, ngoặc / chuỗi
//! nhiều dòng đóng đủ), hay `*.workspace = true` mà workspace không khai báo là lỗi.

use super::{Language, Module, clean_version, read};
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const SYMBOLS: &str = r#"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|const|unsafe|default|extern(?:\s+"[^"]*")?)\s+)*(?:fn|struct|enum|union|trait|impl(?:\s*<[^>]*>)?|mod|type|const|static(?:\s+mut)?|macro_rules!)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"#;

pub static MODULE: Module = Module {
    id: "rust",
    rule_prefix: "rust",
    languages: &[Language {
        id: "rust",
        extensions: &["rs"],
        filenames: &[],
        line_comments: &["//"],
        // Module `#[cfg(test)]` nằm trong file nguồn không nhận ra được bằng đường dẫn: luật dành
        // cho test chỉ dựa vào thư mục `tests/` và file `tests.rs` / `*_test(s).rs`.
        test_globs: &[
            "tests/**/*.rs",
            "**/tests/**/*.rs",
            "**/tests.rs",
            "**/*_test.rs",
            "**/*_tests.rs",
        ],
        symbols: SYMBOLS,
    }],
    rules: include_str!("rules.yml"),
    detect_versions,
};

/// Bảng khoá đầy đủ -> giá trị thô của một file TOML (`package.rust-version` -> `"1.70"`).
type Toml = HashMap<String, String>;

fn detect_versions(root: &Path) -> Result<Vec<(&'static str, String)>> {
    let mut out = Vec::new();
    let manifest = match read(root, "Cargo.toml")? {
        Some(text) => Some(parse_toml(&text).with_context(|| {
            format!("{} không phải TOML hợp lệ", root.join("Cargo.toml").display())
        })?),
        None => None,
    };
    let mut rust = None;
    if let Some(m) = &manifest {
        rust = package_field(root, m, "rust-version")?
            .map(|raw| {
                clean_version(&raw).with_context(|| {
                    format!(
                        "{}: rust-version `{raw}` không đọc được",
                        root.join("Cargo.toml").display()
                    )
                })
            })
            .transpose()?;
    }
    if rust.is_none() {
        rust = toolchain_version(root)?;
    }
    if let Some(v) = rust {
        out.push(("rust", v));
    }
    if let Some(m) = &manifest {
        // Chỉ crate (có [package]) hoặc workspace có [workspace.package] mới có edition.
        let is_package = m.keys().any(|k| k.starts_with("package."));
        let edition = package_field(root, m, "edition")?;
        match edition {
            Some(e) => {
                if !["2015", "2018", "2021", "2024"].contains(&e.as_str()) {
                    bail!(
                        "{}: edition `{e}` không hợp lệ",
                        root.join("Cargo.toml").display()
                    );
                }
                out.push(("edition", e));
            }
            None if is_package => out.push(("edition", "2015".into())),
            None => {}
        }
    }
    Ok(out)
}

/// Giá trị chuỗi của `package.<key>` (hoặc `workspace.package.<key>` khi file là workspace ảo); trường
/// kế thừa `<key>.workspace = true` lấy từ Cargo.toml workspace gần nhất phía trên.
fn package_field(dir: &Path, m: &Toml, key: &str) -> Result<Option<String>> {
    let own = format!("package.{key}");
    if let Some(v) = m.get(&own) {
        if let Some(s) = toml_string(v) {
            return Ok(Some(s));
        }
        if inherits(v) {
            return workspace_field(dir, key).map(Some);
        }
        bail!(
            "{}: `{own}` phải là chuỗi hoặc {{ workspace = true }}",
            dir.join("Cargo.toml").display()
        );
    }
    if m.get(&format!("{own}.workspace")).map(String::as_str) == Some("true") {
        return workspace_field(dir, key).map(Some);
    }
    if !m.keys().any(|k| k.starts_with("package.")) {
        return Ok(m
            .get(&format!("workspace.package.{key}"))
            .and_then(|v| toml_string(v)));
    }
    Ok(None)
}

/// `{ workspace = true }`.
fn inherits(v: &str) -> bool {
    let inner: String = v.chars().filter(|c| !c.is_whitespace()).collect();
    inner == "{workspace=true}"
}

/// `workspace.package.<key>` của Cargo.toml có `[workspace]` gần nhất (tính cả thư mục này).
fn workspace_field(dir: &Path, key: &str) -> Result<String> {
    for d in ancestors_to_repo_root(dir) {
        let Some(text) = read(&d, "Cargo.toml")? else {
            continue;
        };
        let m = parse_toml(&text).with_context(|| {
            format!("{} không phải TOML hợp lệ", d.join("Cargo.toml").display())
        })?;
        if !m.keys().any(|k| k == "workspace" || k.starts_with("workspace.")) {
            continue;
        }
        return m
            .get(&format!("workspace.package.{key}"))
            .and_then(|v| toml_string(v))
            .with_context(|| {
                format!(
                    "{}: `{key}.workspace = true` nhưng {} không có workspace.package.{key}",
                    dir.join("Cargo.toml").display(),
                    d.join("Cargo.toml").display()
                )
            });
    }
    bail!(
        "{}: `{key}.workspace = true` nhưng không tìm thấy Cargo.toml có [workspace] phía trên",
        dir.join("Cargo.toml").display()
    )
}

/// Version trong rust-toolchain.toml / rust-toolchain gần nhất (rustup tìm từ thư mục lên trên).
fn toolchain_version(dir: &Path) -> Result<Option<String>> {
    for d in ancestors_to_repo_root(dir) {
        if let Some(text) = read(&d, "rust-toolchain.toml")? {
            return channel(&text, &d.join("rust-toolchain.toml"));
        }
        if let Some(text) = read(&d, "rust-toolchain")? {
            let t = text.trim();
            // Dạng cũ: cả file chỉ là tên channel.
            if !t.contains('=') && !t.contains('[') {
                return Ok(channel_version(t));
            }
            return channel(&text, &d.join("rust-toolchain"));
        }
    }
    Ok(None)
}

fn channel(text: &str, path: &Path) -> Result<Option<String>> {
    let m = parse_toml(text)
        .with_context(|| format!("{} không phải TOML hợp lệ", path.display()))?;
    Ok(m.get("toolchain.channel")
        .and_then(|v| toml_string(v))
        .and_then(|c| channel_version(&c)))
}

/// `1.89.0` / `1.89` -> version; `stable`, `nightly-2025-01-01`, `beta` -> None (không phải version).
fn channel_version(c: &str) -> Option<String> {
    let c = c.trim();
    c.starts_with(|ch: char| ch.is_ascii_digit())
        .then(|| clean_version(c))
        .flatten()
}

/// Các thư mục từ `dir` lên tới thư mục chứa `.git` (gốc repo), gần trước.
fn ancestors_to_repo_root(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for d in dir.ancestors() {
        out.push(d.to_path_buf());
        if d.join(".git").exists() {
            break;
        }
    }
    out
}

/// Chuỗi TOML một dòng `"..."` / `'...'` -> nội dung.
fn toml_string(v: &str) -> Option<String> {
    let v = v.trim();
    for q in ['"', '\''] {
        if let Some(inner) = v.strip_prefix(q).and_then(|r| r.strip_suffix(q)) {
            return Some(inner.to_string());
        }
    }
    None
}

/// Đọc TOML đủ cho Cargo.toml / rust-toolchain.toml: bảng khoá đầy đủ (`[a.b]` + `c.d = v` ->
/// `a.b.c.d`) -> giá trị thô (chuỗi, số, mảng / bảng inline giữ nguyên chữ). Kiểm cú pháp mức dòng:
/// header đóng ngoặc, mỗi dòng là `key = value`, mảng / bảng / chuỗi nhiều dòng phải đóng.
fn parse_toml(text: &str) -> Result<Toml> {
    let mut out = Toml::new();
    let mut table = String::new();
    let mut lines = text.lines().enumerate();
    while let Some((i, raw)) = lines.next() {
        let line = strip_comment(raw).trim().to_string();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            let inner = line
                .strip_prefix("[[")
                .and_then(|l| l.strip_suffix("]]"))
                .or_else(|| line.strip_prefix('[').and_then(|l| l.strip_suffix(']')))
                .with_context(|| format!("dòng {}: header bảng sai `{line}`", i + 1))?;
            let name = normalize_key(inner).with_context(|| format!("dòng {}", i + 1))?;
            out.entry(name.clone()).or_default();
            table = name;
            continue;
        }
        let Some((k, v)) = split_key_value(&line) else {
            bail!("dòng {}: không phải `khoá = giá trị`: `{line}`", i + 1);
        };
        let key = normalize_key(k).with_context(|| format!("dòng {}", i + 1))?;
        let mut value = v.trim().to_string();
        if value.is_empty() {
            bail!("dòng {}: thiếu giá trị của `{key}`", i + 1);
        }
        // Giá trị nhiều dòng: đọc tiếp tới khi ngoặc / chuỗi ba dấu nháy đóng.
        while !complete(&value).with_context(|| format!("dòng {}: giá trị của `{key}`", i + 1))? {
            let Some((_, next)) = lines.next() else {
                bail!("dòng {}: giá trị của `{key}` không được đóng", i + 1);
            };
            value.push('\n');
            value.push_str(next);
        }
        let full = if table.is_empty() {
            key
        } else {
            format!("{table}.{key}")
        };
        out.insert(full, strip_comment(&value).trim().to_string());
    }
    Ok(out)
}

/// Khoá TOML (`a.b`, `"a.b".c`, `a . b`) -> dạng chấm không nháy; khoá rỗng là lỗi.
fn normalize_key(k: &str) -> Result<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quote = None;
    for ch in k.trim().chars() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '"' | '\'') => quote = Some(ch),
            (None, '.') => parts.push(std::mem::take(&mut cur)),
            (None, c) if c.is_whitespace() => {}
            (None, c) if c.is_ascii_alphanumeric() || c == '_' || c == '-' => cur.push(c),
            (None, c) => bail!("khoá có ký tự lạ `{c}`: `{k}`"),
        }
    }
    if quote.is_some() {
        bail!("khoá thiếu dấu nháy đóng: `{k}`");
    }
    parts.push(cur);
    if parts.iter().any(String::is_empty) {
        bail!("khoá rỗng: `{k}`");
    }
    Ok(parts.join("."))
}

/// Tách `key = value` ở dấu `=` đầu tiên ngoài chuỗi.
fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let mut quote = None;
    for (i, ch) in line.char_indices() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(ch),
            (None, '=') => return Some((&line[..i], &line[i + 1..])),
            _ => {}
        }
    }
    None
}

/// Bỏ comment `#` nằm ngoài chuỗi.
fn strip_comment(line: &str) -> &str {
    let mut quote = None;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        match (quote, ch) {
            (Some('"'), '\\') if !escaped => {
                escaped = true;
                continue;
            }
            (Some(q), c) if c == q && !escaped => quote = None,
            (None, '"' | '\'') => quote = Some(ch),
            (None, '#') => return &line[..i],
            _ => {}
        }
        escaped = false;
    }
    line
}

/// Giá trị đã đủ: ngoặc `[` `{` đóng hết, chuỗi ba dấu nháy đóng. Chuỗi thường không đóng trên
/// dòng của nó là lỗi.
fn complete(value: &str) -> Result<bool> {
    for q in ["\"\"\"", "'''"] {
        if value.starts_with(q) {
            return Ok(value.len() >= 6 && value[3..].contains(q));
        }
    }
    let mut depth: i32 = 0;
    let mut quote = None;
    let mut escaped = false;
    for raw in value.lines() {
        let line = if quote.is_none() {
            strip_comment(raw)
        } else {
            raw
        };
        for ch in line.chars() {
            match (quote, ch) {
                (Some('"'), '\\') if !escaped => {
                    escaped = true;
                    continue;
                }
                (Some(q), c) if c == q && !escaped => quote = None,
                (Some(_), _) => {}
                (None, '"' | '\'') => quote = Some(ch),
                (None, '[' | '{') => depth += 1,
                (None, ']' | '}') => depth -= 1,
                _ => {}
            }
            escaped = false;
        }
        if quote.is_some() {
            bail!("chuỗi chưa đóng trên dòng `{}`", raw.trim());
        }
    }
    Ok(depth <= 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, rel: &str, body: &str) {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    fn repo() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join(".git")).unwrap();
        d
    }

    #[test]
    fn doc_rust_version_va_edition() {
        let d = repo();
        write(
            d.path(),
            "Cargo.toml",
            "[package]\nname = \"x\" # tên\nversion = \"0.1.0\"\nedition = \"2021\"\nrust-version = \"1.70\"\n\n[dependencies]\nserde = { version = \"1\", features = [\n  \"derive\",\n] }\n",
        );
        assert_eq!(
            detect_versions(d.path()).unwrap(),
            vec![("rust", "1.70".to_string()), ("edition", "2021".to_string())]
        );
        // Không ghi edition: cargo dùng 2015. Không có rust-version: lấy theo rust-toolchain.toml.
        write(d.path(), "Cargo.toml", "[package]\nname = \"x\"\n");
        write(
            d.path(),
            "rust-toolchain.toml",
            "[toolchain]\nchannel = \"1.89.0\"\ncomponents = [\"clippy\"]\n",
        );
        assert_eq!(
            detect_versions(d.path()).unwrap(),
            vec![("rust", "1.89.0".to_string()), ("edition", "2015".to_string())]
        );
        // `stable` không phải version.
        write(d.path(), "rust-toolchain.toml", "[toolchain]\nchannel = \"stable\"\n");
        assert_eq!(
            detect_versions(d.path()).unwrap(),
            vec![("edition", "2015".to_string())]
        );
        std::fs::remove_file(d.path().join("rust-toolchain.toml")).unwrap();
        write(d.path(), "rust-toolchain", "1.75\n");
        assert_eq!(detect_versions(d.path()).unwrap()[0].1, "1.75");
    }

    #[test]
    fn ke_thua_tu_workspace() {
        let d = repo();
        write(
            d.path(),
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.package]\nedition = \"2024\"\nrust-version = \"1.85\"\n",
        );
        write(
            d.path(),
            "crates/a/Cargo.toml",
            "[package]\nname = \"a\"\nedition.workspace = true\nrust-version = { workspace = true }\n",
        );
        assert_eq!(
            detect_versions(&d.path().join("crates/a")).unwrap(),
            vec![("rust", "1.85".to_string()), ("edition", "2024".to_string())]
        );
        // Workspace ảo: đọc [workspace.package].
        assert_eq!(
            detect_versions(d.path()).unwrap(),
            vec![("rust", "1.85".to_string()), ("edition", "2024".to_string())]
        );
        // Kế thừa mà workspace không khai báo là lỗi.
        write(d.path(), "Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
        let err = detect_versions(&d.path().join("crates/a")).unwrap_err();
        assert!(format!("{err:#}").contains("workspace.package"), "{err:#}");
    }

    #[test]
    fn cargo_toml_hong_la_loi() {
        let d = repo();
        for bad in [
            "[package\nname = \"x\"\n",
            "[package]\nname \"x\"\n",
            "[package]\nname = \"x\"\nfeatures = [\n  \"a\",\n",
            "[package]\nrust-version = 1.70\n",
            "[package]\nedition = \"2027\"\n",
            "[package]\nname = \"x\n",
        ] {
            write(d.path(), "Cargo.toml", bad);
            assert!(detect_versions(d.path()).is_err(), "phải lỗi: {bad}");
        }
    }

    #[test]
    fn outline_rust() {
        let re = regex::Regex::new(SYMBOLS).unwrap();
        let name = |l: &str| re.captures(l).map(|c| c["name"].to_string());
        assert_eq!(name("pub(crate) async fn run(x: u8) {").as_deref(), Some("run"));
        assert_eq!(name("impl<T: Clone> Engine<T> {").as_deref(), Some("Engine"));
        assert_eq!(name("pub static MODULE: Module = Module {").as_deref(), Some("MODULE"));
        assert_eq!(name("macro_rules! register {").as_deref(), Some("register"));
        assert_eq!(name("    unsafe extern \"C\" fn cb() {").as_deref(), Some("cb"));
        assert_eq!(name("    let x = fn_ptr();"), None);
    }
}
