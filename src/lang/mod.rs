//! Lớp ngôn ngữ.
//!
//! - Core chỉ biết nhận diện file (đuôi, comment dòng, file test, dòng khai báo) để chạy luật chung.
//! - Mỗi ngôn ngữ chi tiết là một module trong `src/lang/<id>/`: bảng ngôn ngữ, bộ luật riêng
//!   (`rules.yml`) và cách đọc version của dự án.
//! - Module được bật khi build bằng cargo feature cùng tên, và dự án chọn module bằng
//!   `languages:` trong `.aiguard.yml`.
//!
//! Thêm ngôn ngữ: tạo `src/lang/<id>/mod.rs` khai báo `pub static MODULE`, thêm feature trong
//! Cargo.toml (cả `default`) và một dòng trong `register!` bên dưới. Test `feature_khop_module`
//! báo lỗi nếu quên một chỗ.

use anyhow::{Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;

pub struct Language {
    pub id: &'static str,
    pub extensions: &'static [&'static str],
    /// Tên file đầy đủ không có đuôi (Gemfile, Rakefile...).
    pub filenames: &'static [&'static str],
    pub line_comments: &'static [&'static str],
    pub test_globs: &'static [&'static str],
    /// Regex dòng khai báo (class / hàm...) có nhóm `name`, dùng cho outline / đọc theo symbol.
    /// Rỗng = ngôn ngữ không hỗ trợ outline.
    pub symbols: &'static str,
}

/// Module ngôn ngữ: cắm vào core mà không sửa engine.
/// Đọc version từ thư mục dự án: danh sách (tên thành phần, version).
pub type DetectVersions = fn(&Path) -> Result<Vec<(&'static str, String)>>;

pub struct Module {
    pub id: &'static str,
    /// Tiền tố id của mọi luật trong module (`ruby.`, `js.`...).
    pub rule_prefix: &'static str,
    pub languages: &'static [Language],
    /// YAML luật riêng của ngôn ngữ (nhúng vào binary).
    pub rules: &'static str,
    /// Đọc version runtime / framework từ file của dự án: (tên, version). File khai báo hỏng là lỗi.
    pub detect_versions: DetectVersions,
}

/// Thêm ngôn ngữ: tạo `src/lang/<id>/`, thêm feature trong Cargo.toml, thêm một dòng ở đây.
macro_rules! register {
    ($($m:ident = $f:literal),* $(,)?) => {
        $( #[cfg(feature = $f)] mod $m; )*
        /// Các module đã build vào binary.
        pub fn modules() -> &'static [&'static Module] {
            static M: OnceLock<Vec<&'static Module>> = OnceLock::new();
            M.get_or_init(|| vec![$( #[cfg(feature = $f)] &$m::MODULE, )*])
        }
    };
}
register!(
    ruby = "ruby",
    javascript = "javascript",
    python = "python",
    go = "go",
    php = "php",
    csharp = "csharp",
    rust = "rust",
);

/// Đọc file trong `dir`; không có file thì `Ok(None)`, lỗi đọc khác là lỗi.
#[cfg_attr(
    not(any(
        feature = "ruby",
        feature = "javascript",
        feature = "python",
        feature = "go",
        feature = "php",
        feature = "csharp",
        feature = "rust"
    )),
    allow(dead_code)
)] // chỉ module ngôn ngữ dùng
pub fn read(dir: &Path, rel: &str) -> Result<Option<String>> {
    match std::fs::read_to_string(dir.join(rel)) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("đọc {}", dir.join(rel).display())),
    }
}

/// Nhóm 1 của regex đầu tiên khớp trong file.
#[cfg_attr(
    not(any(
        feature = "ruby",
        feature = "javascript",
        feature = "python",
        feature = "go",
        feature = "php",
        feature = "csharp",
        feature = "rust"
    )),
    allow(dead_code)
)] // chỉ module ngôn ngữ dùng
pub fn capture(dir: &Path, rel: &str, re: &str) -> Result<Option<String>> {
    let re = Regex::new(re).context("regex trong module ngôn ngữ")?;
    Ok(read(dir, rel)?.and_then(|t| re.captures(&t).map(|c| c[1].trim().to_string())))
}

/// Chuỗi version đầu tiên (bỏ ký tự điều kiện như `>=`, `^`, `~>`), phải đọc được.
#[cfg_attr(
    not(any(
        feature = "ruby",
        feature = "javascript",
        feature = "python",
        feature = "go",
        feature = "php",
        feature = "csharp",
        feature = "rust"
    )),
    allow(dead_code)
)] // chỉ module ngôn ngữ dùng
pub fn clean_version(raw: &str) -> Option<String> {
    let start = raw.find(|c: char| c.is_ascii_digit())?;
    let v: String = raw[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    crate::version::parse(&v).map(|_| v.trim_end_matches('.').to_string())
}

/// Đọc file JSON khai báo dự án; JSON hỏng là lỗi (không coi như "chưa có version").
#[cfg_attr(
    not(any(
        feature = "ruby",
        feature = "javascript",
        feature = "python",
        feature = "go",
        feature = "php",
        feature = "csharp",
        feature = "rust"
    )),
    allow(dead_code)
)] // chỉ module ngôn ngữ dùng
pub fn read_json(dir: &Path, rel: &str) -> Result<Option<serde_json::Value>> {
    read(dir, rel)?
        .map(|t| {
            serde_json::from_str(crate::config::strip_bom(&t))
                .with_context(|| format!("{} không phải JSON hợp lệ", dir.join(rel).display()))
        })
        .transpose()
}

/// Version gói trong package.json / composer.json (`dependencies` + `devDependencies` / `require`).
#[cfg_attr(
    not(any(
        feature = "ruby",
        feature = "javascript",
        feature = "python",
        feature = "go",
        feature = "php",
        feature = "csharp",
        feature = "rust"
    )),
    allow(dead_code)
)] // chỉ module ngôn ngữ dùng
pub fn json_dep(v: &serde_json::Value, sections: &[&str], name: &str) -> Option<String> {
    sections
        .iter()
        .find_map(|s| v.get(s)?.get(name)?.as_str().and_then(clean_version))
}

pub const UNIVERSAL_RULES: &str = include_str!("../../rules/universal.yml");
/// Checkpoint review chung cho mọi ngôn ngữ.
pub const REVIEW_CHECKPOINTS: &str = include_str!("../../rules/review.yml");

/// Ngôn ngữ chưa có module riêng: core vẫn nhận diện để chạy luật chung (bí mật, conflict...).
static GENERIC: &[Language] = &[
    #[cfg(not(feature = "rust"))]
    Language {
        id: "rust",
        extensions: &["rs"],
        filenames: &[],
        line_comments: &["//"],
        test_globs: &["tests/**/*.rs", "**/tests/**/*.rs"],
        symbols: r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+|const\s+|unsafe\s+)*(?:fn|struct|enum|trait|impl|mod|type)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)",
    },
    #[cfg(not(feature = "csharp"))]
    Language {
        id: "csharp",
        extensions: &["cs"],
        filenames: &[],
        line_comments: &["//"],
        test_globs: &["**/*Tests.cs", "**/*Test.cs"],
        symbols: r"^\s*(?:(?:public|private|protected|internal|static|abstract|sealed|partial|async|override|virtual)\s+)*(?:class|interface|struct|record|enum)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)",
    },
    Language {
        id: "java",
        extensions: &["java", "kt", "kts"],
        filenames: &[],
        line_comments: &["//"],
        test_globs: &["**/src/test/**"],
        symbols: r"^\s*(?:(?:public|private|protected|internal|static|abstract|final|open|data|sealed)\s+)*(?:class|interface|enum|object|fun)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)",
    },
    Language {
        id: "shell",
        extensions: &["sh", "bash", "zsh"],
        filenames: &[],
        line_comments: &["#"],
        test_globs: &[],
        symbols: r"^\s*(?:function\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_-]*)\s*\(\)",
    },
    Language {
        id: "sql",
        extensions: &["sql"],
        filenames: &[],
        line_comments: &["--"],
        test_globs: &[],
        symbols: "",
    },
    // Họ cú pháp C (comment `//`): luật chung áp như mọi ngôn ngữ code.
    Language {
        id: "c-like",
        extensions: &[
            "c", "h", "cc", "cpp", "cxx", "hpp", "hh", "m", "mm", "swift", "dart", "scala",
            "groovy", "gradle", "zig", "sol", "proto",
        ],
        filenames: &["Jenkinsfile"],
        line_comments: &["//"],
        test_globs: &[
            "**/test/**",
            "**/tests/**",
            "**/*Tests.swift",
            "**/*_test.dart",
        ],
        symbols: "",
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
        filenames: &[
            ".env",
            "Dockerfile",
            ".npmrc",
            ".pypirc",
            ".netrc",
            ".pgpass",
        ],
        line_comments: &["#"],
        test_globs: &[],
        symbols: "",
    },
    // Văn bản / tài liệu: chỉ để luật chung (bí mật, conflict marker...) không bỏ sót file lạ đuôi.
    Language {
        id: "text",
        extensions: &[
            "txt", "md", "markdown", "rst", "adoc", "csv", "tsv", "xml", "html", "htm", "svg",
        ],
        filenames: &[],
        line_comments: &[],
        test_globs: &[],
        symbols: "",
    },
];

/// Mọi file văn bản chưa có ngôn ngữ nào nhận (đuôi lạ, không đuôi như `Makefile`, `bin/deploy`):
/// vẫn chạy luật chung (bí mật, bypass, AI bỏ dở code...), để dự án ngôn ngữ chưa có module không bị bỏ trống.
/// Comment `#` và `//` là hai kiểu phổ biến nhất; file nhị phân bị loại khi đọc (có byte NUL).
static OTHER: Language = Language {
    id: "other",
    extensions: &[],
    filenames: &[],
    line_comments: &["#", "//"],
    test_globs: &["**/test/**", "**/tests/**", "**/spec/**"],
    symbols: "",
};

/// Đuôi không bao giờ quét: nhị phân, hoặc sinh tự động (lockfile, source map) toàn chuỗi băm dễ trùng luật bí mật.
const SKIP_EXTENSIONS: &[&str] = &[
    "lock", "sum", "map", "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "icns", "tif", "tiff",
    "psd", "ai", "sketch", "fig", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "gz",
    "tgz", "bz2", "xz", "7z", "rar", "tar", "jar", "war", "ear", "class", "so", "dylib", "dll",
    "exe", "bin", "o", "a", "lib", "obj", "pyc", "pyo", "wasm", "woff", "woff2", "ttf", "otf",
    "eot", "mp3", "mp4", "m4a", "mov", "avi", "wav", "ogg", "webm", "flac", "sqlite", "sqlite3",
    "db", "dump", "keystore", "jks", "p12", "pfx", "der", "pdb", "nupkg", "snk",
];

/// (id ngôn ngữ, dòng mở phần test trong file nguồn), xem `Language::test_region_start`.
const TEST_REGION_MARKERS: &[(&str, &str)] = &[("rust", "#[cfg(test)]")];

pub fn module(id: &str) -> Option<&'static Module> {
    modules().iter().copied().find(|m| m.id == id)
}

/// Id các module có trong bản build.
pub fn ids() -> Vec<&'static str> {
    modules().iter().map(|m| m.id).collect()
}

/// Như `module` nhưng báo lỗi kèm danh sách module có.
pub fn module_or_err(id: &str) -> Result<&'static Module> {
    module(id).with_context(|| {
        format!(
            "không có module ngôn ngữ `{id}` trong bản build (có: {})",
            ids().join(", ")
        )
    })
}

/// Module chứa ngôn ngữ `lang_id`.
pub fn module_of(lang_id: &str) -> Option<&'static Module> {
    modules()
        .iter()
        .copied()
        .find(|m| m.languages.iter().any(|l| l.id == lang_id))
}

/// Id ngôn ngữ của mọi module, kể cả module không được build (feature tắt): luật chung nhắc tới
/// chúng vẫn hợp lệ, chỉ không chạy vì không có file nào được nhận là ngôn ngữ đó.
const MODULE_LANGUAGE_IDS: &[&str] = &[
    "ruby",
    "erb",
    "javascript",
    "typescript",
    "vue",
    "python",
    "go",
    "php",
    "csharp",
    "razor",
    "msbuild",
    "rust",
];

/// Id ngôn ngữ hợp lệ trong `languages:` của luật.
pub fn is_known_language(id: &str) -> bool {
    by_id(id).is_some() || id == OTHER.id || MODULE_LANGUAGE_IDS.contains(&id)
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
    let ext = name.rsplit_once('.').map(|(_, e)| e);
    if let Some(ext) = ext {
        if let Some(lang) = all_languages().find(|l| l.extensions.contains(&ext)) {
            return Some(lang);
        }
        if SKIP_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()) {
            return None;
        }
    }
    Some(&OTHER)
}

/// Ngôn ngữ dành cho file chưa ngôn ngữ nào nhận (xem `OTHER`).
pub fn is_other(lang: &Language) -> bool {
    std::ptr::eq(lang, &OTHER)
}

pub fn by_id(id: &str) -> Option<&'static Language> {
    all_languages().find(|l| l.id == id)
}

impl Language {
    pub fn is_test_file(&self, rel_path: &str) -> bool {
        static SETS: OnceLock<HashMap<&'static str, GlobSet>> = OnceLock::new();
        let sets = SETS.get_or_init(|| {
            // `other` không nằm trong `all_languages` (không nhận theo đuôi) nhưng vẫn có glob test.
            all_languages()
                .chain(std::iter::once(&OTHER))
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

    /// Dòng bắt đầu phần test nằm ngay trong file nguồn, nếu ngôn ngữ có quy ước đó: Rust đặt
    /// `#[cfg(test)]` (không thụt lề) trước `mod tests` ở cuối file. Từ dòng này trở đi được coi là
    /// code test.
    pub fn test_region_start(&self, lines: &[&str]) -> Option<usize> {
        let marker = TEST_REGION_MARKERS.iter().find(|(id, _)| *id == self.id)?.1;
        lines.iter().position(|l| l.trim_end() == marker)
    }

    pub fn is_comment_line(&self, line: &str) -> bool {
        let t = line.trim_start();
        self.line_comments.iter().any(|p| t.starts_with(p))
    }

    /// Regex khai báo đã biên dịch; `None` nếu ngôn ngữ không hỗ trợ outline.
    pub fn symbol_re(&self) -> Option<&'static Regex> {
        static SETS: OnceLock<HashMap<&'static str, Regex>> = OnceLock::new();
        SETS.get_or_init(|| {
            all_languages()
                .filter(|l| !l.symbols.is_empty())
                .map(|l| {
                    (
                        l.id,
                        Regex::new(l.symbols).expect("regex symbols trong bảng ngôn ngữ"),
                    )
                })
                .collect()
        })
        .get(self.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn danh_sach_id_ngon_ngu_module_day_du() {
        for m in modules() {
            for l in m.languages {
                assert!(
                    MODULE_LANGUAGE_IDS.contains(&l.id),
                    "thiếu `{}` trong MODULE_LANGUAGE_IDS",
                    l.id
                );
            }
        }
        #[cfg(all(
            feature = "ruby",
            feature = "javascript",
            feature = "python",
            feature = "go",
            feature = "php",
            feature = "csharp",
            feature = "rust"
        ))]
        for id in MODULE_LANGUAGE_IDS {
            assert!(by_id(id).is_some(), "`{id}` không thuộc module nào");
        }
        assert!(!is_known_language("cobol"));
    }

    #[test]
    fn phan_test_trong_file_nguon_rust() {
        let rs = by_id("rust").unwrap();
        let lines = [
            "fn f() {}",
            "    #[cfg(test)]",
            "#[cfg(test)]",
            "mod tests {",
        ];
        assert_eq!(rs.test_region_start(&lines), Some(2));
        assert_eq!(rs.test_region_start(&lines[..2]), None);
    }

    #[test]
    fn file_chua_co_module_van_nhan_ra_file_test() {
        assert!(OTHER.is_test_file("spec/models/car_spec.foo"));
        assert!(OTHER.is_test_file("app/tests/x"));
        assert!(!OTHER.is_test_file("app/models/car.foo"));
    }

    #[test]
    fn nhan_dien_ngon_ngu() {
        assert_eq!(detect("config/.env.production").unwrap().id, "config");
        assert_eq!(detect("src/main.rs").unwrap().id, "rust");
        assert_eq!(detect("README.md").unwrap().id, "text");
        // Đuôi lạ / không đuôi vẫn được quét bằng luật chung; lockfile, nhị phân thì không.
        assert_eq!(detect("bin/noext").unwrap().id, "other");
        assert_eq!(detect("App/Main.swift").unwrap().id, "c-like");
        assert!(detect("yarn.lock").is_none());
        assert!(detect("img/a.JPG").is_none());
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
        let detect = module("ruby").unwrap().detect_versions;
        assert_eq!(
            detect(d.path()).unwrap(),
            vec![
                ("ruby", "3.3.3".to_string()),
                ("rails", "7.1.3.4".to_string())
            ]
        );
        std::fs::write(d.path().join(".ruby-version"), "ruby-2.1.10\n").unwrap();
        assert_eq!(detect(d.path()).unwrap()[0].1, "2.1.10");
    }

    #[cfg(feature = "javascript")]
    #[test]
    fn package_json_tim_tool_lint() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("package.json"),
            r#"{"devDependencies": {"eslint": "^8.57.0", "@typescript-eslint/parser": "~7.1.0", "eslint-plugin-vue": "latest", "typescript": "5.4.2"}}"#,
        )
        .unwrap();
        let found = (module("javascript").unwrap().detect_versions)(d.path()).unwrap();
        assert!(
            found.contains(&("eslint", "8.57.0".to_string())),
            "{found:?}"
        );
        assert!(
            found.contains(&("typescript-eslint", "7.1.0".to_string())),
            "{found:?}"
        );
        assert!(
            found.contains(&("typescript", "5.4.2".to_string())),
            "{found:?}"
        );
        // Version không đọc được thì không ghi (luật theo version để người dùng tự điền).
        assert!(
            !found.iter().any(|(k, _)| *k == "eslint-plugin-vue"),
            "{found:?}"
        );
    }

    #[cfg(feature = "javascript")]
    #[test]
    fn package_json_hong_la_loi() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("package.json"), "{ hỏng").unwrap();
        let err = (module("javascript").unwrap().detect_versions)(d.path()).unwrap_err();
        assert!(format!("{err:#}").contains("package.json"));
    }

    #[test]
    fn lam_sach_version() {
        assert_eq!(clean_version(">=3.10").as_deref(), Some("3.10"));
        assert_eq!(clean_version("^8.1").as_deref(), Some("8.1"));
        assert_eq!(clean_version("v18.17.0\n").as_deref(), Some("18.17.0"));
        assert_eq!(clean_version("lts/*"), None);
    }

    #[test]
    fn id_ngon_ngu_khong_trung_va_symbols_hop_le() {
        let mut seen = std::collections::HashSet::new();
        for l in all_languages() {
            assert!(seen.insert(l.id), "trùng id ngôn ngữ {}", l.id);
            if !l.symbols.is_empty() {
                let re = l.symbol_re().unwrap();
                assert!(
                    re.capture_names().any(|n| n == Some("name")),
                    "{} thiếu nhóm name",
                    l.id
                );
            }
        }
    }

    /// Mọi feature trong `default` của Cargo.toml phải có module tương ứng (và ngược lại), trừ
    /// feature chỉ có grammar AST.
    #[cfg(all(
        feature = "ruby",
        feature = "javascript",
        feature = "python",
        feature = "go",
        feature = "php",
        feature = "csharp",
        feature = "rust"
    ))]
    #[test]
    fn feature_khop_module() {
        let cargo = include_str!("../../Cargo.toml");
        let line = cargo.lines().find(|l| l.starts_with("default = ")).unwrap();
        let mut features: Vec<&str> = line
            .split('"')
            .enumerate()
            .filter(|(i, _)| i % 2 == 1)
            .map(|(_, s)| s)
            .collect();
        features.sort();
        let mut have = ids();
        have.sort();
        assert_eq!(features, have);
    }
}
