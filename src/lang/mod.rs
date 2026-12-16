//! Lớp ngôn ngữ.
//!
//! - Core chỉ biết nhận diện file (đuôi, comment dòng, file test) để chạy luật chung.
//! - Mỗi ngôn ngữ chi tiết là một module trong `src/lang/<id>/`: bảng ngôn ngữ, bộ luật riêng
//!   (`rules.yml`) và (tuỳ chọn) bộ phân tích AST cài `Analyzer`.
//! - Module được bật khi build bằng cargo feature cùng tên, và dự án chọn module bằng
//!   `languages:` trong `.codeguard.yml`.
//!
//! Thêm ngôn ngữ: tạo `src/lang/<id>/mod.rs` khai báo `pub static MODULE`, thêm feature trong
//! Cargo.toml và một dòng trong `modules()`. Không phải sửa engine.

use crate::finding::Finding;
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;

#[cfg(feature = "go")]
mod go;
#[cfg(feature = "javascript")]
mod javascript;
#[cfg(feature = "php")]
mod php;
#[cfg(feature = "python")]
mod python;
#[cfg(feature = "ruby")]
mod ruby;

pub struct Language {
    pub id: &'static str,
    pub extensions: &'static [&'static str],
    /// Tên file đầy đủ không có đuôi (Gemfile, Rakefile...).
    pub filenames: &'static [&'static str],
    pub line_comments: &'static [&'static str],
    pub test_globs: &'static [&'static str],
}

/// Module ngôn ngữ: cắm vào core mà không sửa engine.
pub struct Module {
    pub id: &'static str,
    pub languages: &'static [Language],
    /// YAML luật riêng của ngôn ngữ (nhúng vào binary).
    pub rules: &'static str,
    pub analyzers: fn() -> Vec<Box<dyn Analyzer>>,
    /// Đọc version runtime / framework từ file của dự án: (tên, version).
    pub detect_versions: fn(&Path) -> Vec<(&'static str, String)>,
}

/// Đọc file trong repo; không có thì `None`.
#[allow(dead_code)] // dùng bởi các module ngôn ngữ (không dùng khi build không có module nào)
pub fn read(root: &Path, rel: &str) -> Option<String> {
    std::fs::read_to_string(root.join(rel)).ok()
}

/// Nhóm 1 của regex đầu tiên khớp trong file.
#[allow(dead_code)] // dùng bởi các module ngôn ngữ (không dùng khi build không có module nào)
pub fn capture(root: &Path, rel: &str, re: &str) -> Option<String> {
    let text = read(root, rel)?;
    let re = regex::Regex::new(re).expect("regex hằng trong module ngôn ngữ");
    re.captures(&text).map(|c| c[1].trim().to_string())
}

/// Chuỗi version đầu tiên (bỏ ký tự điều kiện như `>=`, `^`, `~>`), phải đọc được.
#[allow(dead_code)] // dùng bởi các module ngôn ngữ (không dùng khi build không có module nào)
pub fn clean_version(raw: &str) -> Option<String> {
    let start = raw.find(|c: char| c.is_ascii_digit())?;
    let v: String = raw[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    crate::version::parse(&v).map(|_| v.trim_end_matches('.').to_string())
}

/// Version gói trong package.json / composer.json (`dependencies` + `devDependencies` / `require`).
#[allow(dead_code)] // dùng bởi các module ngôn ngữ (không dùng khi build không có module nào)
pub fn json_dep(root: &Path, rel: &str, sections: &[&str], name: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(&read(root, rel)?).ok()?;
    sections
        .iter()
        .find_map(|s| v.get(s)?.get(name)?.as_str().and_then(clean_version))
}

/// File đang được phân tích, dùng chung cho luật regex và module AST.
#[allow(dead_code)] // các trường dành cho Analyzer; chưa module nào cài AST
pub struct SourceFile<'a> {
    pub rel_path: &'a str,
    pub text: &'a str,
    pub lang: &'static Language,
    pub is_test: bool,
}

/// Bộ phân tích sâu (AST) của một module: độ phức tạp, đặt tên, code chết...
pub trait Analyzer: Send + Sync {
    /// Id ngôn ngữ (trong `Module::languages`) mà bộ phân tích xử lý.
    fn language(&self) -> &'static str;
    fn analyze(&self, file: &SourceFile) -> Vec<Finding>;
}

pub const UNIVERSAL_RULES: &str = include_str!("../../rules/universal.yml");

/// Ngôn ngữ chưa có module riêng: core vẫn nhận diện để chạy luật chung (bí mật, conflict...).
static GENERIC: &[Language] = &[
    Language {
        id: "rust",
        extensions: &["rs"],
        filenames: &[],
        line_comments: &["//"],
        test_globs: &["tests/**/*.rs", "**/tests/**/*.rs"],
    },
    Language {
        id: "csharp",
        extensions: &["cs"],
        filenames: &[],
        line_comments: &["//"],
        test_globs: &["**/*Tests.cs", "**/*Test.cs"],
    },
    Language {
        id: "java",
        extensions: &["java", "kt", "kts"],
        filenames: &[],
        line_comments: &["//"],
        test_globs: &["**/src/test/**"],
    },
    Language {
        id: "shell",
        extensions: &["sh", "bash", "zsh"],
        filenames: &[],
        line_comments: &["#"],
        test_globs: &[],
    },
    Language {
        id: "sql",
        extensions: &["sql"],
        filenames: &[],
        line_comments: &["--"],
        test_globs: &[],
    },
    // File cấu hình: chỉ cho luật bí mật và luật áp mọi ngôn ngữ.
    Language {
        id: "config",
        extensions: &[
            "yml",
            "yaml",
            "json",
            "toml",
            "ini",
            "env",
            "properties",
            "conf",
            "tf",
            "tfvars",
        ],
        filenames: &[".env", "Dockerfile"],
        line_comments: &["#"],
        test_globs: &[],
    },
];

/// Các module đã build vào binary.
#[allow(clippy::vec_init_then_push)] // mỗi push gắn một cargo feature
pub fn modules() -> &'static [&'static Module] {
    static M: OnceLock<Vec<&'static Module>> = OnceLock::new();
    M.get_or_init(|| {
        #[allow(unused_mut)]
        let mut v: Vec<&'static Module> = Vec::new();
        #[cfg(feature = "ruby")]
        v.push(&ruby::MODULE);
        #[cfg(feature = "javascript")]
        v.push(&javascript::MODULE);
        #[cfg(feature = "python")]
        v.push(&python::MODULE);
        #[cfg(feature = "go")]
        v.push(&go::MODULE);
        #[cfg(feature = "php")]
        v.push(&php::MODULE);
        v
    })
}

pub fn module(id: &str) -> Option<&'static Module> {
    modules().iter().copied().find(|m| m.id == id)
}

/// Module chứa ngôn ngữ `lang_id`.
pub fn module_of(lang_id: &str) -> Option<&'static Module> {
    modules()
        .iter()
        .copied()
        .find(|m| m.languages.iter().any(|l| l.id == lang_id))
}

fn all_languages() -> impl Iterator<Item = &'static Language> {
    modules()
        .iter()
        .flat_map(|m| m.languages.iter())
        .chain(GENERIC.iter())
}

/// Xác định ngôn ngữ theo đường dẫn tương đối. `None` = file không được quét.
pub fn detect(rel_path: &str) -> Option<&'static Language> {
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    if let Some(lang) = all_languages().find(|l| l.filenames.contains(&name)) {
        return Some(lang);
    }
    // `.env.production`, `.env.local`... đều là file env.
    if name.starts_with(".env") {
        return by_id("config");
    }
    let ext = name.rsplit_once('.')?.1;
    all_languages().find(|l| l.extensions.contains(&ext))
}

pub fn by_id(id: &str) -> Option<&'static Language> {
    all_languages().find(|l| l.id == id)
}

impl Language {
    pub fn is_test_file(&self, rel_path: &str) -> bool {
        static SETS: OnceLock<HashMap<&'static str, GlobSet>> = OnceLock::new();
        let sets = SETS.get_or_init(|| {
            all_languages()
                .map(|l| {
                    let mut b = GlobSetBuilder::new();
                    for g in l.test_globs {
                        b.add(Glob::new(g).expect("glob test trong bảng ngôn ngữ phải hợp lệ"));
                    }
                    (
                        l.id,
                        b.build()
                            .expect("globset test trong bảng ngôn ngữ phải hợp lệ"),
                    )
                })
                .collect()
        });
        sets.get(self.id).is_some_and(|s| s.is_match(rel_path))
    }

    pub fn is_comment_line(&self, line: &str) -> bool {
        let t = line.trim_start();
        self.line_comments.iter().any(|p| t.starts_with(p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nhan_dien_ngon_ngu() {
        assert_eq!(detect("config/.env.production").unwrap().id, "config");
        assert_eq!(detect("src/main.rs").unwrap().id, "rust");
        assert!(detect("README.md").is_none());
        assert!(detect("bin/noext").is_none());
    }

    #[cfg(feature = "ruby")]
    #[test]
    fn nhan_dien_ruby() {
        assert_eq!(detect("app/models/user.rb").unwrap().id, "ruby");
        assert_eq!(detect("Gemfile").unwrap().id, "ruby");
        assert_eq!(module_of("erb").unwrap().id, "ruby");
        let rb = by_id("ruby").unwrap();
        assert!(rb.is_test_file("spec/models/user_spec.rb"));
        assert!(!rb.is_test_file("app/models/user.rb"));
    }

    #[cfg(feature = "ruby")]
    #[test]
    fn doc_version_ruby_rails() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("Gemfile.lock"),
            "GEM\n  specs:\n    rails (7.1.3.4)\n      actioncable (= 7.1.3.4)\n\nRUBY VERSION\n   ruby 3.3.3p89\n",
        )
        .unwrap();
        let v = (module("ruby").unwrap().detect_versions)(d.path());
        assert_eq!(
            v,
            vec![
                ("ruby", "3.3.3".to_string()),
                ("rails", "7.1.3.4".to_string())
            ]
        );
        std::fs::write(d.path().join(".ruby-version"), "ruby-2.1.10\n").unwrap();
        assert_eq!(
            (module("ruby").unwrap().detect_versions)(d.path())[0].1,
            "2.1.10"
        );
    }

    #[test]
    fn lam_sach_version() {
        assert_eq!(clean_version(">=3.10").as_deref(), Some("3.10"));
        assert_eq!(clean_version("^8.1").as_deref(), Some("8.1"));
        assert_eq!(clean_version("v18.17.0\n").as_deref(), Some("18.17.0"));
        assert_eq!(clean_version("lts/*"), None);
    }

    #[test]
    fn id_ngon_ngu_khong_trung() {
        let mut seen = std::collections::HashSet::new();
        for l in all_languages() {
            assert!(seen.insert(l.id), "trùng id ngôn ngữ {}", l.id);
        }
    }
}
