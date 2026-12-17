//! Kho symbol của repo: tìm code có sẵn để tái sử dụng (`aiguard_find_reuse`, `aiguard reuse`) và
//! nền cho `aiguard_context`.
//!
//! - Mọi khai báo của repo (class, module, hàm, method, hằng, component, composable...) lấy từ lớp
//!   AST (`crate::ast`) cho ngôn ngữ có grammar; ngôn ngữ khác dùng regex khai báo của bảng ngôn ngữ,
//!   hoặc regex khai báo chung cho file code chưa có module (Swift, Dart, C...) để core vẫn dùng được.
//! - Cache ở `.git/aiguard-symbols` (được bảo vệ như mọi `.git/aiguard-*`), khoá theo từng file:
//!   đường dẫn + mtime + kích thước. File đổi thì chỉ parse lại file đó.
//! - `.git` chỉ đọc (mount `:ro`, quyền) hoặc không phải repo git: không có cache, kho dựng trong bộ
//!   nhớ và câu trả lời ghi rõ lý do; cache chỉ để tăng tốc nên không ảnh hưởng kết quả.
//! - Xếp hạng: trùng tên > đầu tên > từ trong tên (tách camelCase / snake_case) > chữ ký / doc
//!   comment > tên file; cộng điểm cho `reuse_roots`, trừ điểm file test.

use crate::config::inside_repo;
use crate::engine::{Engine, decode};
use crate::{ast, git, lang};
use anyhow::{Context, Result, bail};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

/// Tên file cache trong thư mục git.
pub const CACHE_FILE: &str = "aiguard-symbols";
/// Đổi khi định dạng cache hoặc cách trích symbol đổi: cache cũ bị dựng lại.
const CACHE_FORMAT: u32 = 1;
/// Số kết quả tối đa của một lần tìm.
pub const MAX_LIMIT: usize = 100;

/// Một khai báo trong kho.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    /// `class`, `function`, `method`, `component`, `composable`, `const`... (xem `kind_of`).
    #[serde(rename = "k")]
    pub kind: String,
    #[serde(rename = "n")]
    pub name: String,
    /// Tên đầy đủ (container + tên) khi khác `name`.
    #[serde(rename = "q", default, skip_serializing_if = "Option::is_none")]
    pub qualified: Option<String>,
    #[serde(rename = "l")]
    pub line: usize,
    /// Dòng khai báo (đã bỏ khoảng trắng hai đầu, tối đa 160 ký tự).
    #[serde(rename = "s")]
    pub sig: String,
    /// Doc comment liền trên (hoặc docstring Python), tối đa 160 ký tự.
    #[serde(rename = "d", default, skip_serializing_if = "String::is_empty")]
    pub doc: String,
    /// JS / TS / Vue: có `export` không. Ngôn ngữ khác: `None`.
    #[serde(rename = "e", default, skip_serializing_if = "Option::is_none")]
    pub exported: Option<bool>,
}

impl Entry {
    pub fn full_name(&self) -> &str {
        self.qualified.as_deref().unwrap_or(&self.name)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FileSyms {
    /// mtime (giây, nano giây) và kích thước lúc trích.
    #[serde(rename = "t")]
    mtime: (u64, u32),
    #[serde(rename = "z")]
    size: u64,
    #[serde(rename = "y")]
    symbols: Vec<Entry>,
    /// Dữ liệu tính sẵn để tìm nhanh (không lưu cache, tính lại khi nạp).
    #[serde(skip)]
    prep: Prep,
}

/// Phần tính sẵn của một file: từ trong tên file, có phải test, và của từng symbol.
#[derive(Clone, Debug, Default)]
struct Prep {
    stem_tokens: Vec<String>,
    test: bool,
    role: Option<&'static str>,
    /// File Vue / Svelte (single-file component).
    sfc: bool,
    symbols: Vec<SymPrep>,
}

#[derive(Clone, Debug, Default)]
struct SymPrep {
    /// Tên (bỏ `self.`) viết thường; tên đầy đủ viết thường; tên chỉ giữ chữ / số.
    name_l: String,
    full_l: String,
    name_sq: String,
    name_tokens: Vec<String>,
    /// Từ trong chữ ký + doc comment.
    hay_tokens: Vec<String>,
}

impl FileSyms {
    fn prepare(&mut self, rel: &str) {
        let stem = rel.rsplit('/').next().unwrap_or(rel);
        self.prep = Prep {
            stem_tokens: tokens(stem.rsplit_once('.').map_or(stem, |(s, _)| s)),
            test: is_test_path(rel),
            role: role_of(rel),
            sfc: rel.ends_with(".vue") || rel.ends_with(".svelte"),
            symbols: self
                .symbols
                .iter()
                .map(|e| {
                    let name = e.name.strip_prefix("self.").unwrap_or(&e.name);
                    SymPrep {
                        name_l: name.to_lowercase(),
                        full_l: e.full_name().to_lowercase(),
                        name_sq: squash(name),
                        name_tokens: tokens(name),
                        hay_tokens: tokens(&format!("{} {}", e.sig, e.doc)),
                    }
                })
                .collect(),
        };
    }
}

#[derive(Serialize, Deserialize)]
struct CacheData {
    format: u32,
    /// Phiên bản aiguard + grammar có trong bản build: đổi thì cách trích có thể khác.
    build: String,
    files: BTreeMap<String, FileSyms>,
}

fn build_id() -> String {
    format!(
        "{}+{}",
        env!("CARGO_PKG_VERSION"),
        ast::grammar_ids().join(",")
    )
}

/// Trạng thái cache trên đĩa, để báo cho người dùng.
#[derive(Clone, Debug, PartialEq)]
pub enum CacheState {
    /// Đọc / ghi `.git/aiguard-symbols` bình thường.
    Ok(PathBuf),
    /// Không dùng được cache: lý do (không phải repo git, `.git` chỉ đọc...). Kho chỉ nằm trong bộ nhớ.
    Off(String),
}

/// Kết quả lần làm mới gần nhất.
#[derive(Clone, Debug, Default)]
pub struct Refresh {
    pub files: usize,
    pub symbols: usize,
    /// File phải parse lại (mới / đổi) trong lần này.
    pub parsed: usize,
    pub removed: usize,
    pub too_large: Vec<String>,
    pub elapsed: Duration,
    /// Lý do cache trên đĩa bị bỏ (hỏng / khác phiên bản), nếu có.
    pub discarded: Option<String>,
}

/// Kho symbol của một repo.
pub struct Registry {
    root: PathBuf,
    files: BTreeMap<String, FileSyms>,
    pub cache: CacheState,
    /// Đã đọc cache trên đĩa chưa (chỉ đọc một lần cho mỗi `Registry`).
    loaded: bool,
    pub last: Refresh,
}

/// File có trích symbol được: grammar AST, regex khai báo của ngôn ngữ, hoặc file code chưa có
/// module (regex khai báo chung).
pub fn indexable(rel: &str) -> bool {
    if ast::has_grammar(rel) {
        return true;
    }
    let Some(l) = lang::detect(rel) else {
        return false;
    };
    l.symbol_re().is_some() || generic_code(rel, l)
}

/// File code chưa có module và chưa có regex khai báo riêng: họ C (Swift, Dart, C...) và file đuôi lạ
/// (không tính file không đuôi như `Makefile`, vì thường không phải code khai báo hàm).
fn generic_code(rel: &str, l: &lang::Language) -> bool {
    let has_ext = rel.rsplit('/').next().is_some_and(|n| n.contains('.'));
    l.symbol_re().is_none() && (l.id == "c-like" || (lang::is_other(l) && has_ext))
}

/// Regex khai báo chung cho file code chưa có grammar / regex riêng.
fn generic_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^\s*(?:export\s+)?(?:(?:public|private|protected|internal|static|final|open|abstract|async|inline|extern|override|data|sealed)\s+)*(?:func|function|fn|def|defp|fun|class|struct|enum|interface|protocol|extension|trait|object|mixin|typedef)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)",
        )
        .expect("regex khai báo chung")
    })
}

fn mtime_of(meta: &std::fs::Metadata) -> Result<(u64, u32)> {
    let t = meta.modified().context("hệ thống file không có mtime")?;
    // mtime trước 1970 (đồng hồ hỏng): coi như 0, file vẫn được so theo kích thước + lần sau đổi.
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    Ok((d.as_secs(), d.subsec_nanos()))
}

impl Registry {
    /// Kho rỗng của repo `engine.root`; chỗ đặt cache tính một lần ở đây.
    pub fn open(engine: &Engine) -> Result<Self> {
        let cache = if git::toplevel(&engine.root)?.is_none() {
            CacheState::Off(format!(
                "{} không phải repo git, không có chỗ lưu cache",
                engine.root.display()
            ))
        } else {
            CacheState::Ok(git::git_path(&engine.root, CACHE_FILE)?)
        };
        Ok(Self {
            root: engine.root.clone(),
            files: BTreeMap::new(),
            cache,
            loaded: false,
            last: Refresh::default(),
        })
    }

    /// Đọc cache trên đĩa (lần đầu), rồi đối chiếu với file hiện có: file mới / đổi thì parse lại,
    /// file mất thì bỏ. Có thay đổi thì ghi lại cache (lỗi ghi được báo trong `cache`, không làm
    /// hỏng câu trả lời).
    pub fn refresh(&mut self, engine: &Engine) -> Result<&Refresh> {
        let started = Instant::now();
        let mut discarded = None;
        if !self.loaded {
            self.loaded = true;
            discarded = self.load_cache();
        }
        // Liệt kê + stat song song trong một lượt duyệt.
        let files: Vec<(String, std::fs::Metadata)> = engine
            .walk_files(indexable)?
            .into_iter()
            .filter_map(|(f, m)| Some((f, m?)))
            .collect();
        let mut changed: Vec<(String, (u64, u32), u64)> = Vec::new();
        let mut too_large = Vec::new();
        let mut keep: HashSet<&str> = HashSet::with_capacity(files.len());
        for (f, meta) in &files {
            if meta.len() > engine.cfg.max_file_bytes {
                too_large.push(f.clone());
                continue;
            }
            keep.insert(f.as_str());
            let mtime = mtime_of(meta)?;
            let same = self
                .files
                .get(f)
                .is_some_and(|s| s.mtime == mtime && s.size == meta.len());
            if !same {
                changed.push((f.clone(), mtime, meta.len()));
            }
        }
        let before = self.files.len();
        self.files.retain(|f, _| keep.contains(f.as_str()));
        let removed = before - self.files.len();
        let parsed = changed.len();
        for (f, syms) in extract_all(&self.root, changed)? {
            self.files.insert(f, syms);
        }
        if (parsed > 0 || removed > 0 || discarded.is_some())
            && let CacheState::Ok(path) = &self.cache
        {
            let data = CacheData {
                format: CACHE_FORMAT,
                build: build_id(),
                files: std::mem::take(&mut self.files),
            };
            let saved = serde_json::to_string(&data)
                .context("ghi cache symbol")
                .and_then(|json| git::write_state(path, &json));
            self.files = data.files;
            if let Err(e) = saved {
                // Lý do thật (thường là `.git` chỉ đọc): báo trong câu trả lời, kho vẫn nằm trong
                // bộ nhớ nên kết quả không đổi; lần sau trong cùng process không cần ghi lại.
                self.cache = CacheState::Off(format!(
                    "không ghi được .git/{CACHE_FILE} ({}); kho chỉ nằm trong bộ nhớ",
                    e.root_cause()
                ));
            }
        }
        self.last = Refresh {
            files: self.files.len(),
            symbols: self.files.values().map(|s| s.symbols.len()).sum(),
            parsed,
            removed,
            too_large,
            elapsed: started.elapsed(),
            discarded,
        };
        Ok(&self.last)
    }

    /// Nạp cache trên đĩa vào bộ nhớ. Trả lý do nếu cache có mà không dùng được (khi đó dựng lại).
    fn load_cache(&mut self) -> Option<String> {
        let CacheState::Ok(path) = &self.cache else {
            return None;
        };
        let text = match git::read_state(path) {
            Ok(Some(t)) => t,
            Ok(None) => return None,
            Err(e) => {
                // Không đọc được (quyền, symlink): không tin file này, cũng không ghi đè lên nó.
                let why = format!("không đọc được .git/{CACHE_FILE} ({e:#})");
                self.cache = CacheState::Off(why.clone());
                return Some(why);
            }
        };
        match serde_json::from_str::<CacheData>(&text) {
            Ok(d) if d.format == CACHE_FORMAT && d.build == build_id() => {
                self.files = d.files;
                for (f, syms) in self.files.iter_mut() {
                    syms.prepare(f);
                }
                None
            }
            Ok(_) => Some("cache của phiên bản aiguard khác, dựng lại".into()),
            Err(e) => Some(format!("cache hỏng ({e}), dựng lại")),
        }
    }

    /// Ghi chú về kho cho câu trả lời: chỉ khi có điều đáng biết (vừa dựng nhiều file, cache tắt...).
    pub fn note(&self) -> Option<String> {
        let r = &self.last;
        let mut parts = Vec::new();
        if r.parsed > 0 {
            parts.push(format!(
                "parse {} file trong {} ms",
                r.parsed,
                r.elapsed.as_millis()
            ));
        }
        if r.removed > 0 {
            parts.push(format!("bỏ {} file đã xoá", r.removed));
        }
        if let Some(d) = &r.discarded {
            parts.push(d.clone());
        }
        if let CacheState::Off(why) = &self.cache {
            parts.push(format!("cache tắt: {why}"));
        }
        if !r.too_large.is_empty() {
            parts.push(format!(
                "bỏ qua {} file lớn hơn max_file_bytes",
                r.too_large.len()
            ));
        }
        (!parts.is_empty()).then(|| {
            format!(
                "(kho symbol: {} file, {} symbol; {})",
                r.files,
                r.symbols,
                parts.join("; ")
            )
        })
    }

    /// Symbol của một file trong kho (đã làm mới).
    pub fn symbols_of(&self, rel: &str) -> Option<&[Entry]> {
        self.files.get(rel).map(|s| s.symbols.as_slice())
    }

    pub fn files(&self) -> impl Iterator<Item = &String> {
        self.files.keys()
    }
}

/// Parse song song các file đổi (tối đa 8 luồng).
fn extract_all(
    root: &Path,
    changed: Vec<(String, (u64, u32), u64)>,
) -> Result<Vec<(String, FileSyms)>> {
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .clamp(1, 8)
        .min(changed.len().max(1));
    let changed = &changed;
    let parts: Vec<Result<Vec<(String, FileSyms)>>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(|| -> Result<Vec<(String, FileSyms)>> {
                    let mut out = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some((f, mtime, size)) = changed.get(i) else {
                            break;
                        };
                        let path = root.join(f);
                        let bytes = match std::fs::read(&path) {
                            Ok(b) => b,
                            // Bị xoá ngay sau khi stat: bỏ, lần làm mới sau sẽ không thấy nó nữa.
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                            Err(e) => {
                                return Err(e).with_context(|| format!("đọc {}", path.display()));
                            }
                        };
                        // File đuôi lạ có thể là nhị phân: không có khai báo nào để lấy.
                        let symbols = if !ast::has_grammar(f) && bytes.contains(&0) {
                            Vec::new()
                        } else {
                            extract(f, &decode(bytes))?
                        };
                        let mut syms = FileSyms {
                            mtime: *mtime,
                            size: *size,
                            symbols,
                            prep: Prep::default(),
                        };
                        syms.prepare(f);
                        out.push((f.clone(), syms));
                    }
                    Ok(out)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    Err(anyhow::anyhow!("lỗi nội bộ (panic) khi dựng kho symbol"))
                })
            })
            .collect()
    });
    let mut out = Vec::new();
    for p in parts {
        out.extend(p?);
    }
    Ok(out)
}

fn is_js_family(rel: &str) -> bool {
    matches!(
        rel.rsplit_once('.').map(|(_, e)| e),
        Some("js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" | "vue" | "svelte")
    )
}

/// File JS / TS là ES module (có `import` / `export` ở đầu dòng).
fn is_es_module(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?m)^\s*(?:export|import)\b").expect("regex ES module"))
        .is_match(text)
}

/// `useXxx`: composable của Vue / hook của React.
fn is_composable_name(name: &str) -> bool {
    name.strip_prefix("use")
        .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_uppercase()))
}

/// Tên khai báo được `export` ở chỗ khác trong file: `export { a, b as c }`, `export default Foo`.
fn exported_names(text: &str) -> HashSet<String> {
    static RE: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (list, default) = RE.get_or_init(|| {
        (
            Regex::new(r"(?m)^\s*export\s*\{([^}]*)\}").expect("regex export list"),
            Regex::new(r"(?m)^\s*export\s+default\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*;?\s*$")
                .expect("regex export default"),
        )
    });
    let mut out = HashSet::new();
    for c in list.captures_iter(text) {
        for item in c[1].split(',') {
            let name = item.split_whitespace().next().unwrap_or("");
            if !name.is_empty() {
                out.insert(name.to_string());
            }
        }
    }
    for c in default.captures_iter(text) {
        out.insert(c[1].to_string());
    }
    out
}

/// Tên component của file Vue / Svelte theo tên file: `user-card.vue` -> `UserCard`,
/// `users/index.vue` -> `Users`.
fn sfc_name(rel: &str) -> String {
    let mut parts = rel.rsplit('/');
    let file = parts.next().unwrap_or(rel);
    let stem = file.rsplit_once('.').map_or(file, |(s, _)| s);
    let base = if stem.eq_ignore_ascii_case("index") {
        parts.next().unwrap_or(stem)
    } else {
        stem
    };
    tokens(base)
        .iter()
        .map(|t| {
            let mut c = t.chars();
            c.next()
                .map(|f| f.to_uppercase().chain(c).collect::<String>())
                .unwrap_or_default()
        })
        .collect()
}

fn clip(s: &str, n: usize) -> String {
    let t = s.trim();
    if t.chars().count() <= n {
        t.to_string()
    } else {
        let mut out: String = t.chars().take(n - 1).collect();
        out.push('…');
        out
    }
}

/// Doc comment liền trên dòng `start` (tính từ 1), các dòng comment trong khối trước dòng tên
/// (`///` của Rust nằm trong khối), hoặc docstring Python ngay dưới dòng tên.
fn doc_of(lines: &[&str], start: usize, line: usize) -> String {
    let is_comment = |l: &str| {
        let t = l.trim_start();
        ["//", "#", "/*", "*", "--", "'''"]
            .iter()
            .any(|p| t.starts_with(p))
            && !t.starts_with("#[")
            && !t.starts_with("#!")
    };
    let mut picked: Vec<&str> = Vec::new();
    let mut i = start.saturating_sub(1);
    while i > 0 && is_comment(lines[i - 1]) {
        i -= 1;
    }
    picked.extend(&lines[i..start.saturating_sub(1).min(lines.len())]);
    if start < line {
        picked.extend(
            lines[start - 1..(line - 1).min(lines.len())]
                .iter()
                .filter(|l| is_comment(l)),
        );
    }
    if picked.is_empty()
        && let Some(next) = lines.get(line)
    {
        let t = next.trim_start();
        if t.starts_with("\"\"\"") || t.starts_with("'''") {
            picked.push(next);
        }
    }
    let text: Vec<String> = picked
        .iter()
        .map(|l| {
            l.trim()
                .trim_start_matches(['/', '*', '#', '!', '-', '"', '\''])
                .trim_end_matches(['/', '*', '"', '\''])
                .trim()
                .to_string()
        })
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with('@')
                && !l.starts_with("frozen_string_literal")
                // Khai báo mã hoá / chế độ editor (`-*- coding: utf-8 -*-`, `encoding: utf-8`), không phải doc.
                && !l.starts_with("-*-")
                && !l.starts_with("coding:")
                && !l.starts_with("encoding:")
                && !l.starts_with("rubocop:")
                && !l.starts_with("eslint-")
        })
        .collect();
    clip(&text.join(" "), 160)
}

/// Loại của khai báo trong kho: loại AST, riêng JS / TS đổi hàm `useXxx` thành `composable`.
fn kind_of(rel: &str, kind: ast::Kind, name: &str) -> String {
    let k = kind.as_str();
    if is_js_family(rel)
        && matches!(kind, ast::Kind::Function | ast::Kind::Const)
        && is_composable_name(name)
    {
        return "composable".into();
    }
    k.to_string()
}

/// Loại đoán từ phần dòng khai báo đứng trước tên (nhánh regex).
fn kind_from_sig(head: &str) -> &'static str {
    const WORDS: &[(&str, &str)] = &[
        ("class", "class"),
        ("interface", "interface"),
        ("protocol", "interface"),
        ("struct", "struct"),
        ("record", "class"),
        ("enum", "enum"),
        ("trait", "trait"),
        ("impl", "impl"),
        ("mod", "module"),
        ("module", "module"),
        ("object", "class"),
        ("type", "type"),
        ("typedef", "type"),
        ("extension", "class"),
        ("mixin", "class"),
    ];
    for w in head.split(|c: char| !c.is_alphanumeric() && c != '_') {
        if let Some((_, k)) = WORDS.iter().find(|(word, _)| *word == w) {
            return k;
        }
    }
    "function"
}

/// Khai báo của một file cho kho.
pub fn extract(rel: &str, text: &str) -> Result<Vec<Entry>> {
    let lines: Vec<&str> = text.lines().collect();
    let sfc = rel.ends_with(".vue") || rel.ends_with(".svelte");
    // `export` chỉ có nghĩa với ES module: file script cũ (không import / export) và khối script của
    // SFC (dùng qua component) không đánh dấu.
    let js = is_js_family(rel) && !sfc && is_es_module(text);
    let exports = if js {
        exported_names(text)
    } else {
        HashSet::new()
    };
    let mut out = Vec::new();
    if sfc {
        let props = lines
            .iter()
            .position(|l| l.contains("defineProps") || l.trim_start().starts_with("props:"));
        out.push(Entry {
            kind: "component".into(),
            name: sfc_name(rel),
            qualified: None,
            line: props.map_or(1, |i| i + 1),
            sig: props.map_or_else(|| "(single-file component)".into(), |i| clip(lines[i], 160)),
            doc: String::new(),
            exported: Some(true),
        });
    }
    if let Some(found) = ast::symbols(rel, text) {
        let found = found.with_context(|| format!("parse `{rel}`"))?;
        // Hàm lồng trong hàm (callback, hàm phụ cục bộ) không gọi lại được từ chỗ khác.
        let functions: HashSet<String> = found
            .iter()
            .filter(|s| {
                matches!(
                    s.kind,
                    ast::Kind::Function | ast::Kind::Method | ast::Kind::Component
                )
            })
            .map(|s| s.qualified())
            .collect();
        for s in found {
            if s.kind == ast::Kind::Impl {
                continue; // trùng với struct / enum / trait cùng tên
            }
            if s.container.as_ref().is_some_and(|c| functions.contains(c)) {
                continue;
            }
            let qualified = s.qualified();
            let exported = js.then(|| {
                let head = lines.get(s.start_line - 1).map_or("", |l| l.trim_start());
                // Khối `<script setup>` của SFC không export gì: dùng qua component.
                head.starts_with("export") || exports.contains(&s.name)
            });
            out.push(Entry {
                kind: kind_of(rel, s.kind, &s.name),
                qualified: (qualified != s.name).then_some(qualified),
                line: s.line,
                sig: clip(&s.signature, 160),
                doc: doc_of(&lines, s.start_line, s.line),
                exported,
                name: s.name,
            });
        }
        return Ok(out);
    }
    let Some(l) = lang::detect(rel) else {
        return Ok(out);
    };
    let re = match l.symbol_re() {
        Some(re) => re,
        None if generic_code(rel, l) => generic_re(),
        None => return Ok(out),
    };
    for (i, line) in lines.iter().enumerate() {
        let Some(c) = re.captures(line) else { continue };
        out.push(Entry {
            kind: kind_from_sig(&line[..c.name("name").map_or(0, |m| m.start())]).into(),
            name: c["name"].to_string(),
            qualified: None,
            line: i + 1,
            sig: clip(line, 160),
            doc: doc_of(&lines, i + 1, i + 1),
            exported: None,
        });
    }
    Ok(out)
}

/// Tách tên thành từ thường: `usePermission` -> [use, permission], `check_permission` ->
/// [check, permission], `HTMLParser2` -> [html, parser, 2].
pub fn tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    for word in s.split(|c: char| !c.is_alphanumeric()) {
        let chars: Vec<char> = word.chars().collect();
        let mut cur = String::new();
        for (i, &c) in chars.iter().enumerate() {
            let prev = i.checked_sub(1).map(|j| chars[j]);
            let next = chars.get(i + 1);
            let boundary = match prev {
                None => false,
                Some(p) => {
                    (p.is_lowercase() && c.is_uppercase())
                        || (p.is_alphabetic() != c.is_alphabetic())
                        || (p.is_uppercase()
                            && c.is_uppercase()
                            && next.is_some_and(|n| n.is_lowercase()))
                }
            };
            if boundary && !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            cur.extend(c.to_lowercase());
        }
        if !cur.is_empty() {
            out.push(cur);
        }
    }
    out
}

/// Hai từ coi là một: trùng, hoặc khác số ít / số nhiều (`permission` / `permissions`, `class` /
/// `classes`, `category` / `categories`).
fn same_word(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let (short, long) = if a.len() < b.len() { (a, b) } else { (b, a) };
    match long.strip_prefix(short) {
        Some("s" | "es") => true,
        _ => {
            short.len() >= 3
                && long.ends_with("ies")
                && short.ends_with('y')
                && long[..long.len() - 3] == short[..short.len() - 1]
        }
    }
}

fn squash(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Glob của `reuse_roots` / `golden_examples` sau khi đã kiểm tồn tại.
pub struct ReuseConfig {
    roots: Option<GlobSet>,
    /// Danh sách gốc (tương đối từ gốc repo) để in ra.
    pub root_list: Vec<String>,
    /// (workspace, vai trò, đường dẫn tương đối từ gốc repo).
    pub golden: Vec<(String, String, String)>,
}

fn has_glob_meta(s: &str) -> bool {
    s.contains(['*', '?', '[', '{'])
}

impl ReuseConfig {
    /// Đọc `reuse_roots` / `golden_examples` của gốc và mọi workspace. Đường dẫn không tồn tại là
    /// lỗi kèm tên khoá, để người dùng sửa cấu hình thay vì nhận kết quả âm thầm thiếu.
    pub fn load(engine: &Engine) -> Result<Self> {
        let cfg = &engine.cfg;
        let mut roots: Vec<(String, String)> = cfg
            .reuse_roots
            .iter()
            .map(|r| (String::new(), r.clone()))
            .collect();
        let mut golden: Vec<(String, String, String)> = cfg
            .golden_examples
            .iter()
            .map(|(k, v)| (String::new(), k.clone(), v.clone()))
            .collect();
        for w in &cfg.workspaces {
            let ws = inside_repo(&w.path, "workspaces")?;
            roots.extend(w.reuse_roots.iter().map(|r| (ws.clone(), r.clone())));
            golden.extend(
                w.golden_examples
                    .iter()
                    .map(|(k, v)| (ws.clone(), k.clone(), v.clone())),
            );
        }
        let join = |ws: &str, p: &str| {
            if ws.is_empty() {
                p.to_string()
            } else {
                format!("{ws}/{p}")
            }
        };
        let mut b = GlobSetBuilder::new();
        let mut root_list = Vec::new();
        for (ws, raw) in &roots {
            let key = if ws.is_empty() {
                "reuse_roots".to_string()
            } else {
                format!("workspaces[{ws}].reuse_roots")
            };
            let rel = join(ws, &inside_repo(raw, &key)?);
            // Glob: phần cố định trước ký tự glob đầu tiên phải là thư mục có thật.
            let fixed: Vec<&str> = rel
                .split('/')
                .take_while(|seg| !has_glob_meta(seg))
                .collect();
            let fixed = fixed.join("/");
            let must_exist = if has_glob_meta(&rel) {
                fixed.as_str()
            } else {
                rel.as_str()
            };
            if !must_exist.is_empty() && !engine.root.join(must_exist).is_dir() {
                bail!(
                    "{key}: `{raw}` không phải thư mục có trong repo ({} không tồn tại); sửa {}",
                    engine.root.join(must_exist).display(),
                    crate::config::CONFIG_FILE
                );
            }
            for pat in [rel.clone(), format!("{rel}/**")] {
                b.add(
                    GlobBuilder::new(&pat)
                        .literal_separator(true)
                        .build()
                        .with_context(|| format!("{key}: glob sai `{raw}`"))?,
                );
            }
            root_list.push(rel);
        }
        let mut gold = Vec::new();
        for (ws, role, raw) in golden {
            let key = if ws.is_empty() {
                format!("golden_examples.{role}")
            } else {
                format!("workspaces[{ws}].golden_examples.{role}")
            };
            let rel = join(&ws, &inside_repo(&raw, &key)?);
            if !engine.root.join(&rel).is_file() {
                bail!(
                    "{key}: file `{rel}` không tồn tại; sửa {}",
                    crate::config::CONFIG_FILE
                );
            }
            gold.push((ws, role, rel));
        }
        Ok(Self {
            roots: (!root_list.is_empty())
                .then(|| b.build())
                .transpose()
                .context("reuse_roots")?,
            root_list,
            golden: gold,
        })
    }

    pub fn in_root(&self, rel: &str) -> bool {
        self.roots.as_ref().is_some_and(|g| g.is_match(rel))
    }
}

/// File test (theo bảng ngôn ngữ, hoặc quy ước đặt tên chung).
pub fn is_test_path(rel: &str) -> bool {
    if lang::detect(rel).is_some_and(|l| l.is_test_file(rel)) {
        return true;
    }
    let lower = rel.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    let stem = name.split('.').next().unwrap_or(name);
    let orig = rel.rsplit('/').next().unwrap_or(rel);
    let orig_stem = orig.split('.').next().unwrap_or(orig);
    lower.split('/').any(|seg| {
        matches!(
            seg,
            "spec" | "specs" | "test" | "tests" | "__tests__" | "e2e" | "testing"
        )
    }) || name.contains(".spec.")
        || name.contains(".test.")
        || stem.ends_with("_spec")
        || stem.ends_with("_test")
        || stem.starts_with("test_")
        // .NET / Java / Swift: `UserServiceTests.cs`, `UserTest.java`.
        || (orig_stem.len() > 4 && (orig_stem.ends_with("Tests") || orig_stem.ends_with("Test")))
}

/// Điều kiện tìm.
pub struct Query<'a> {
    pub text: &'a str,
    /// Lọc theo loại (`class`, `function`, `component`, `composable`...) hoặc vai trò của file
    /// (`service`, `helper`...).
    pub kind: Option<&'a str>,
    /// Chỉ trong thư mục / file này (tương đối từ gốc repo).
    pub scope: Option<&'a str>,
    pub limit: usize,
    /// Bỏ file này (file đang tạo / sửa).
    pub exclude: Option<&'a str>,
    /// Chỉ lấy khớp mạnh (trùng tên, đầu tên, đủ mọi từ trong tên); dùng cho gợi ý tự động của
    /// `aiguard_context`, nơi khớp một phần chỉ là nhiễu.
    pub strong: bool,
}

/// Một kết quả.
pub struct Hit<'r> {
    pub file: &'r str,
    pub entry: &'r Entry,
    pub score: i32,
    pub in_root: bool,
    pub test: bool,
    /// File khác có khai báo cùng loại + cùng tên đầy đủ (partial class, hàm chép ở nhiều nơi):
    /// gộp vào một dòng.
    pub also: Vec<&'r str>,
}

/// Điểm khớp tên / chữ ký với câu tìm; 0 = không khớp.
fn match_score(
    p: &SymPrep,
    stem_tokens: &[String],
    q: &str,
    q_sq: &str,
    q_tokens: &[String],
) -> i32 {
    if p.name_l == q || p.full_l == q || (!q_sq.is_empty() && p.name_sq == q_sq) {
        return 1000;
    }
    if !q_sq.is_empty() && p.name_sq.starts_with(q_sq) {
        // Tên càng ngắn càng gần câu tìm.
        return 700 - (p.name_sq.len() - q_sq.len()).min(100) as i32;
    }
    let matched = q_tokens
        .iter()
        .filter(|qt| {
            p.name_tokens
                .iter()
                .any(|nt| same_word(nt, qt) || (qt.len() >= 4 && nt.starts_with(qt.as_str())))
        })
        .count();
    if !q_tokens.is_empty() && matched == q_tokens.len() {
        // Mọi từ của câu tìm có trong tên: tên ít từ thừa xếp trước.
        let extra = p.name_tokens.len().saturating_sub(matched) as i32;
        return 500 - extra.min(10) * 10;
    }
    if q_sq.len() >= 4 && p.name_sq.contains(q_sq) {
        return 350;
    }
    if matched > 0 && q_tokens.len() > 1 {
        return 200 + (100 * matched / q_tokens.len()) as i32;
    }
    let all_in = |words: &[String]| {
        !q_tokens.is_empty()
            && q_tokens
                .iter()
                .all(|qt| words.iter().any(|h| same_word(h, qt)))
    };
    if all_in(&p.hay_tokens) {
        return 120;
    }
    if all_in(stem_tokens) {
        return 80;
    }
    0
}

/// Vai trò của file theo tên / thư mục (controller, service, helper, component...).
pub fn role_of(rel: &str) -> Option<&'static str> {
    let file = rel.rsplit('/').next().unwrap_or(rel);
    let stem = file.split('.').next().unwrap_or(file);
    let ext = file.rsplit_once('.').map(|(_, e)| e);
    if is_test_path(rel) {
        return Some("test");
    }
    const SUFFIX: &[(&str, &str)] = &[
        ("controller", "controller"),
        ("service", "service"),
        ("helper", "helper"),
        ("job", "job"),
        ("worker", "job"),
        ("mailer", "mailer"),
        ("repository", "repository"),
        ("decorator", "decorator"),
        ("presenter", "presenter"),
        ("serializer", "serializer"),
        ("validator", "validator"),
        ("policy", "policy"),
        ("store", "store"),
        ("query", "query"),
        ("form", "form"),
        ("middleware", "middleware"),
        ("handler", "handler"),
        ("util", "util"),
        ("utils", "util"),
    ];
    let stem_tokens = tokens(stem);
    if let Some(last) = stem_tokens.last()
        && stem_tokens.len() > 1
        && let Some((_, r)) = SUFFIX.iter().find(|(s, _)| s == last)
    {
        return Some(r);
    }
    if is_composable_name(stem) {
        return Some("composable");
    }
    if matches!(ext, Some("vue" | "svelte")) {
        return Some("component");
    }
    const DIRS: &[(&str, &str)] = &[
        ("controllers", "controller"),
        ("models", "model"),
        ("services", "service"),
        ("helpers", "helper"),
        ("concerns", "concern"),
        ("jobs", "job"),
        ("workers", "job"),
        ("mailers", "mailer"),
        ("migrate", "migration"),
        ("migrations", "migration"),
        ("components", "component"),
        ("composables", "composable"),
        ("hooks", "composable"),
        ("stores", "store"),
        ("store", "store"),
        ("utils", "util"),
        ("util", "util"),
        ("lib", "util"),
        ("pages", "page"),
        ("views", "view"),
        ("repositories", "repository"),
        ("api", "api"),
        ("types", "type"),
        ("enums", "enum"),
        ("constants", "const"),
    ];
    let lower = rel.to_ascii_lowercase();
    let dirs: Vec<&str> = lower.split('/').collect();
    for seg in dirs[..dirs.len().saturating_sub(1)].iter().rev() {
        if let Some((_, r)) = DIRS.iter().find(|(d, _)| d == seg) {
            return Some(r);
        }
    }
    (ext == Some("tsx") && stem.starts_with(|c: char| c.is_ascii_uppercase()))
        .then_some("component")
}

fn kind_matches(want: &str, e: &Entry, role: Option<&str>) -> bool {
    let want = want.trim().to_ascii_lowercase();
    let want = match want.as_str() {
        "constant" | "constants" => "const",
        "hook" | "hooks" => "composable",
        "func" | "fn" => "function",
        other => other,
    };
    // Số nhiều: `services`, `helpers` (không cắt `class`).
    let singular = want
        .strip_suffix('s')
        .filter(|_| !want.ends_with("ss"))
        .unwrap_or(want);
    [want, singular]
        .iter()
        .any(|w| e.kind == *w || (*w == "function" && e.kind == "method") || role == Some(*w))
}

/// Tìm symbol trong kho, xếp theo điểm.
pub fn search<'r>(reg: &'r Registry, cfg: &ReuseConfig, q: &Query) -> Vec<Hit<'r>> {
    let ql = q.text.trim().to_lowercase();
    let q_sq = squash(&ql);
    let q_tokens = tokens(&ql);
    let scope = q
        .scope
        .filter(|s| !s.is_empty() && *s != ".")
        .map(|s| s.trim_end_matches('/'));
    let scope_dir = scope.map(|s| format!("{s}/"));
    let mut hits = Vec::new();
    for (file, syms) in &reg.files {
        if let (Some(s), Some(d)) = (scope, &scope_dir)
            && file != s
            && !file.starts_with(d.as_str())
        {
            continue;
        }
        if q.exclude == Some(file.as_str()) {
            continue;
        }
        let mut in_root: Option<bool> = None;
        let test = syms.prep.test;
        for (e, p) in syms.symbols.iter().zip(&syms.prep.symbols) {
            let base = match_score(p, &syms.prep.stem_tokens, &ql, &q_sq, &q_tokens);
            if base == 0 || (q.strong && base < 400) {
                continue;
            }
            if let Some(k) = q.kind
                && !kind_matches(k, e, syms.prep.role)
            {
                continue;
            }
            let in_root = *in_root.get_or_insert_with(|| cfg.in_root(file));
            let mut score = base;
            if in_root {
                score += 60;
            }
            if test {
                // File test luôn xếp sau mọi file thường có khớp.
                score -= 1000;
            } else if syms.prep.role == Some("migration") {
                // Migration không phải code để gọi lại.
                score -= 400;
            }
            match e.exported {
                Some(true) => score += 10,
                // Hàm riêng của module: muốn dùng phải export, xếp sau hàm đã export.
                Some(false) => score -= 60,
                None => {}
            }
            // Biến / hàm trong `<script>` của SFC là của riêng component đó.
            if syms.prep.sfc && e.kind != "component" {
                score -= 150;
            }
            if e.kind == "method" {
                score -= 15;
            }
            hits.push(Hit {
                file,
                entry: e,
                score,
                in_root,
                test,
                also: Vec::new(),
            });
        }
    }
    hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.entry.name.len().cmp(&b.entry.name.len()))
            .then(a.file.cmp(b.file))
            .then(a.entry.line.cmp(&b.entry.line))
    });
    // Gộp khai báo trùng loại + tên đầy đủ ở nhiều file: giữ dòng điểm cao nhất.
    let mut out: Vec<Hit<'r>> = Vec::new();
    let mut seen: std::collections::HashMap<(&str, &str), usize> = std::collections::HashMap::new();
    for h in hits {
        let key = (h.entry.kind.as_str(), h.entry.full_name());
        match seen.get(&key) {
            Some(&i) => out[i].also.push(h.file),
            None if out.len() < q.limit => {
                seen.insert(key, out.len());
                out.push(h);
            }
            None => {}
        }
    }
    out
}

/// Một dòng kết quả (và dòng doc nếu có).
pub fn hit_line(h: &Hit) -> String {
    let e = h.entry;
    let mut tags = Vec::new();
    if h.in_root {
        tags.push("reuse");
    }
    if h.test {
        tags.push("test");
    }
    if e.exported == Some(false) {
        tags.push("không export");
    }
    let tags = if tags.is_empty() {
        String::new()
    } else {
        format!(" [{}]", tags.join(", "))
    };
    let mut out = format!(
        "- {} {}{tags} {}:{}  {}",
        e.kind,
        e.full_name(),
        h.file,
        e.line,
        clip(&e.sig, 120)
    );
    if !h.also.is_empty() {
        out += &format!(
            "  (cùng tên ở {} file khác, ví dụ {})",
            h.also.len(),
            h.also[0]
        );
    }
    if !e.doc.is_empty() {
        out += &format!("\n    doc: {}", clip(&e.doc, 120));
    }
    out
}

/// Câu trả lời của `aiguard_find_reuse` / `aiguard reuse`.
pub fn find_reuse_text(engine: &Engine, reg: &mut Registry, q: &Query) -> Result<String> {
    if q.text.trim().is_empty() {
        bail!("thiếu `query`");
    }
    let cfg = ReuseConfig::load(engine)?;
    reg.refresh(engine)?;
    let hits = search(reg, &cfg, q);
    let mut out = Vec::new();
    if hits.is_empty() {
        out.push(format!(
            "Không thấy symbol nào khớp `{}`{} trong {} file ({} symbol). Thử từ khác (tiếng Anh, từ gốc, tên miền nghiệp vụ), hoặc aiguard_search để tìm theo chữ.",
            q.text.trim(),
            q.kind.map(|k| format!(" (loại {k})")).unwrap_or_default(),
            reg.last.files,
            reg.last.symbols
        ));
    } else {
        out.push(format!(
            "{} symbol khớp `{}` (trùng tên > đầu tên > từ trong tên > chữ ký / doc; [reuse] = trong reuse_roots). Dùng lại nếu hợp, đọc bằng aiguard_read_symbol trước khi viết mới:",
            hits.len(),
            q.text.trim()
        ));
        out.extend(hits.iter().map(hit_line));
    }
    if cfg.root_list.is_empty() {
        out.push(
            "(chưa khai báo reuse_roots trong .aiguard.yml: kết quả không được ưu tiên theo thư mục dùng chung)"
                .into(),
        );
    }
    if let Some(n) = reg.note() {
        out.push(n);
    }
    Ok(out.join("\n"))
}

/// Thư mục dùng chung gợi ý cho `init`: theo quy ước của từng stack, chỉ thư mục có thật.
/// `files`: mọi file của repo (tương đối từ gốc); `workspaces`: thư mục workspace (rỗng = gốc).
pub fn suggest_roots(files: &[String], workspaces: &[String]) -> Vec<String> {
    // Quy ước theo stack: Rails, Vue / React / Node, Go, PHP (Laravel), .NET, Rust.
    const KNOWN: &[&str] = &[
        "app/helpers",
        "app/services",
        "app/models/concerns",
        "app/controllers/concerns",
        "app/lib",
        "lib",
        "src/components",
        "src/composables",
        "src/hooks",
        "src/utils",
        "src/lib",
        "src/services",
        "src/stores",
        "src/helpers",
        "components",
        "composables",
        "utils",
        "stores",
        "internal",
        "pkg",
        "app/Services",
        "app/Helpers",
    ];
    // Tên thư mục dùng chung ở mọi stack (kể cả ngôn ngữ chưa có module: .NET `Services/`...).
    const GENERIC: &[&str] = &[
        "helpers",
        "services",
        "utils",
        "utilities",
        "common",
        "shared",
        "composables",
        "hooks",
        "components",
        "extensions",
        "concerns",
    ];
    // Chỉ thư mục có file code (trích được symbol): bỏ thư mục ảnh / template (`images/common`,
    // `views/shared`).
    let mut dirs: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for f in files.iter().filter(|f| indexable(f)) {
        let mut p = f.as_str();
        while let Some((d, _)) = p.rsplit_once('/') {
            if !dirs.insert(d) {
                break;
            }
            p = d;
        }
    }
    let skip = |d: &str| {
        d.split('/').any(|seg| {
            let s = seg.to_ascii_lowercase();
            matches!(
                s.as_str(),
                "test"
                    | "tests"
                    | "spec"
                    | "specs"
                    | "__tests__"
                    | "node_modules"
                    | "vendor"
                    | "dist"
                    | "build"
                    | "docs"
                    | "examples"
                    | "fixtures"
            ) || s.starts_with('.')
        })
    };
    let mut out: Vec<String> = Vec::new();
    let covered = |out: &[String], d: &str| {
        out.iter()
            .any(|o| d == o || d.starts_with(&format!("{o}/")))
    };
    for ws in workspaces {
        let join = |c: &str| {
            if ws.is_empty() {
                c.to_string()
            } else {
                format!("{ws}/{c}")
            }
        };
        for c in KNOWN {
            let d = join(c);
            if dirs.contains(d.as_str()) && !covered(&out, &d) {
                out.push(d);
            }
        }
        // Rust: mã nguồn của crate; Python: thư mục package (có `__init__.py`) ở cấp đầu hoặc dưới `src/`.
        let has = |name: &str| files.iter().any(|f| *f == join(name));
        if has("Cargo.toml") && dirs.contains(join("src").as_str()) && !covered(&out, &join("src"))
        {
            out.push(join("src"));
        }
        for f in files {
            let Some(rest) = (if ws.is_empty() {
                Some(f.as_str())
            } else {
                f.strip_prefix(&format!("{ws}/"))
            }) else {
                continue;
            };
            let rest = rest.strip_prefix("src/").unwrap_or(rest);
            if let Some(pkg) = rest.strip_suffix("/__init__.py")
                && !pkg.contains('/')
                && !skip(pkg)
            {
                let d = f.strip_suffix("/__init__.py").unwrap_or(f).to_string();
                if !covered(&out, &d) {
                    out.push(d);
                }
            }
        }
    }
    // Thư mục mang tên dùng chung ở mọi độ sâu (tối đa 4 cấp tính từ workspace chứa nó): nông trước.
    let depth = |d: &str| {
        let ws = workspaces
            .iter()
            .filter(|w| !w.is_empty() && d.starts_with(&format!("{w}/")))
            .map(String::len)
            .max();
        d[ws.map_or(0, |n| n + 1)..].matches('/').count()
    };
    let mut generic: Vec<&str> = dirs
        .iter()
        .copied()
        .filter(|d| {
            let last = d.rsplit('/').next().unwrap_or(d).to_ascii_lowercase();
            GENERIC.contains(&last.as_str()) && depth(d) < 4 && !skip(d)
        })
        .collect();
    generic.sort_by_key(|d| (depth(d), *d));
    for d in generic {
        if out.len() >= 15 {
            break;
        }
        if !covered(&out, d) {
            out.push(d.to_string());
        }
    }
    out.truncate(15);
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::testutil::repo;

    fn write(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    #[cfg(all(feature = "ruby", feature = "javascript"))]
    fn names(hits: &[Hit]) -> Vec<String> {
        hits.iter()
            .map(|h| h.entry.full_name().to_string())
            .collect()
    }

    #[test]
    fn tach_tu_camel_snake() {
        assert_eq!(tokens("usePermission"), ["use", "permission"]);
        assert_eq!(tokens("check_permission"), ["check", "permission"]);
        assert_eq!(tokens("HTMLParser2"), ["html", "parser", "2"]);
        assert_eq!(tokens("user-card"), ["user", "card"]);
        assert!(same_word("permission", "permissions"));
        assert!(same_word("category", "categories"));
        assert!(!same_word("per", "permission"));
    }

    #[test]
    fn ten_component_vue_theo_ten_file() {
        assert_eq!(sfc_name("src/components/user-card.vue"), "UserCard");
        assert_eq!(sfc_name("src/pages/users/index.vue"), "Users");
        assert_eq!(sfc_name("BaseButton.vue"), "BaseButton");
    }

    #[test]
    fn vai_tro_theo_ten_va_thu_muc() {
        assert_eq!(
            role_of("app/controllers/users_controller.rb"),
            Some("controller")
        );
        assert_eq!(role_of("src/Services/UserService.cs"), Some("service"));
        assert_eq!(
            role_of("src/composables/usePermission.ts"),
            Some("composable")
        );
        assert_eq!(role_of("src/components/Card.vue"), Some("component"));
        assert_eq!(role_of("spec/models/user_spec.rb"), Some("test"));
        assert_eq!(role_of("app/models/user.rb"), Some("model"));
        assert_eq!(role_of("README.md"), None);
    }

    #[test]
    fn regex_chung_cho_ngon_ngu_chua_co_module() {
        let found = extract(
            "Sources/App/Auth.swift",
            "// Kiểm tra quyền\nfunc checkPermission(user: User) -> Bool {\n}\nstruct Token {}\n",
        )
        .unwrap();
        let got: Vec<(&str, &str, &str)> = found
            .iter()
            .map(|e| (e.kind.as_str(), e.name.as_str(), e.doc.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("function", "checkPermission", "Kiểm tra quyền"),
                ("struct", "Token", "")
            ]
        );
        assert!(indexable("lib/a.dart") && !indexable("README.md") && !indexable("Makefile"));
    }

    #[cfg(feature = "javascript")]
    #[test]
    fn js_ts_vue_export_component_composable() {
        let ts = "/** Kiểm tra quyền của user */\nexport function usePermission(role: string) {\n  const local = 1;\n}\nfunction helper() {}\nconst LIMIT = 3;\nexport { LIMIT };\n";
        let got: Vec<(String, String, Option<bool>, String)> = extract("src/a.ts", ts)
            .unwrap()
            .into_iter()
            .map(|e| (e.kind, e.name, e.exported, e.doc))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "composable".into(),
                    "usePermission".into(),
                    Some(true),
                    "Kiểm tra quyền của user".into()
                ),
                ("function".into(), "helper".into(), Some(false), "".into()),
                ("const".into(), "LIMIT".into(), Some(true), "".into()),
            ]
        );
        let vue = "<template><div/></template>\n<script setup lang=\"ts\">\nconst props = defineProps<{ id: number }>()\nfunction save() {}\n</script>\n";
        let got = extract("src/components/user-card.vue", vue).unwrap();
        assert_eq!(got[0].kind, "component");
        assert_eq!(got[0].name, "UserCard");
        assert_eq!(got[0].line, 3);
        assert!(got.iter().any(|e| e.name == "save"));
        let tsx = "const UserCard = () => <div/>;\nexport default UserCard;\n";
        let got = extract("src/UserCard.tsx", tsx).unwrap();
        assert_eq!(
            (got[0].kind.as_str(), got[0].exported),
            ("component", Some(true))
        );
    }

    /// Hàm lồng trong hàm không vào kho; file script cũ (không import / export) không gắn cờ
    /// export; khai báo trùng tên ở nhiều file gộp một dòng; hàm chưa export xếp sau hàm đã export.
    #[cfg(feature = "javascript")]
    #[test]
    fn js_ham_long_script_cu_gop_trung_va_sfc() {
        let got = extract(
            "app/assets/a.js",
            "function outer() {\n  function inner() {}\n}\n",
        )
        .unwrap();
        assert_eq!(
            got.iter()
                .map(|e| (e.full_name(), e.exported))
                .collect::<Vec<_>>(),
            [("outer", None)]
        );
        let d = repo();
        for (rel, body) in [
            (
                "src/views/A.vue",
                "<script setup>\nfunction formatDate(v) {}\n</script>\n",
            ),
            (
                "src/views/B.vue",
                "<script setup>\nfunction formatDate(v) {}\n</script>\n",
            ),
            (
                "src/utils/date.ts",
                "export function formatDateTime(v: Date) {}\nfunction formatDateLocal() {}\n",
            ),
        ] {
            write(d.path(), rel, body);
        }
        let engine = Engine::load(d.path()).unwrap();
        let cfg = ReuseConfig::load(&engine).unwrap();
        let mut reg = Registry::open(&engine).unwrap();
        reg.refresh(&engine).unwrap();
        let hits = search(
            &reg,
            &cfg,
            &Query {
                text: "format date",
                kind: None,
                scope: None,
                limit: 10,
                exclude: None,
                strong: false,
            },
        );
        let lines: Vec<String> = hits.iter().map(hit_line).collect();
        assert_eq!(
            lines,
            [
                // Trùng tên vẫn đứng đầu dù nằm trong SFC; dòng cho thấy hàm bị chép ở 2 file.
                "- function formatDate src/views/A.vue:2  function formatDate(v) {}  (cùng tên ở 1 file khác, ví dụ src/views/B.vue)",
                "- function formatDateTime src/utils/date.ts:1  export function formatDateTime(v: Date) {}",
                "- function formatDateLocal [không export] src/utils/date.ts:2  function formatDateLocal() {}",
            ]
        );
    }

    #[cfg(feature = "ruby")]
    #[test]
    fn doc_comment_ruby_va_ten_day_du() {
        let rb = "module Admin\n  class User\n    # Tìm theo email\n    # (không phân biệt hoa thường)\n    def self.find_by_mail(m)\n    end\n  end\nend\n";
        let got = extract("app/models/admin/user.rb", rb).unwrap();
        let m = got.iter().find(|e| e.name == "self.find_by_mail").unwrap();
        assert_eq!(m.full_name(), "Admin::User::self.find_by_mail");
        assert_eq!(m.doc, "Tìm theo email (không phân biệt hoa thường)");
        assert_eq!(m.kind, "method");
    }

    /// Repo mẫu: helper Ruby, composable TS, test, file Swift (ngôn ngữ chưa có module).
    fn sample() -> tempfile::TempDir {
        let d = repo();
        let r = d.path();
        write(
            r,
            "app/helpers/permission_helper.rb",
            "module PermissionHelper\n  # Kiểm tra quyền truy cập\n  def check_permission(user)\n  end\nend\n",
        );
        write(
            r,
            "app/models/user.rb",
            "class User\n  def admin?\n  end\n  # dùng cho permission cũ\n  def legacy_role\n  end\nend\n",
        );
        write(
            r,
            "src/composables/usePermission.ts",
            "export function usePermission() {}\n",
        );
        write(
            r,
            "src/guards/PermissionGuard.ts",
            "export class PermissionGuard {}\n",
        );
        write(
            r,
            "spec/helpers/permission_helper_spec.rb",
            "def permission_fixture\nend\n",
        );
        write(r, "ios/Perm.swift", "func permissionDenied() {}\n");
        write(
            r,
            ".aiguard.yml",
            "version: 1\nreuse_roots: [app/helpers, 'src/compos*']\n",
        );
        d
    }

    #[cfg(all(feature = "ruby", feature = "javascript"))]
    #[test]
    fn xep_hang_tim_symbol() {
        let d = sample();
        let engine = Engine::load(d.path()).unwrap();
        let cfg = ReuseConfig::load(&engine).unwrap();
        let mut reg = Registry::open(&engine).unwrap();
        reg.refresh(&engine).unwrap();
        let q = |text: &'static str, kind: Option<&'static str>| Query {
            text,
            kind,
            scope: None,
            limit: 15,
            exclude: None,
            strong: false,
        };
        let hits = search(&reg, &cfg, &q("permission", None));
        // Đầu tên (reuse_roots cộng điểm) > từ trong tên > doc comment > file test (luôn cuối).
        assert_eq!(
            names(&hits),
            [
                "PermissionHelper",
                "PermissionGuard",
                "permissionDenied",
                "usePermission",
                "PermissionHelper::check_permission",
                "User::legacy_role",
                "permission_fixture",
            ]
        );
        assert!(hits[0].in_root && hits.last().unwrap().test);
        // Trùng tên xếp trên hết.
        let got = names(&search(&reg, &cfg, &q("PermissionGuard", None)));
        assert_eq!(got[0], "PermissionGuard");
        // Đầu tên.
        let got = names(&search(&reg, &cfg, &q("check_perm", None)));
        assert_eq!(got[0], "PermissionHelper::check_permission");
        // Lọc loại / vai trò.
        let got = names(&search(&reg, &cfg, &q("permission", Some("class"))));
        assert_eq!(got, ["PermissionGuard"]);
        let got = names(&search(&reg, &cfg, &q("permission", Some("helper"))));
        assert!(
            got.iter().all(|n| n.starts_with("PermissionHelper")),
            "{got:?}"
        );
        assert!(search(&reg, &cfg, &q("zzzqqq", None)).is_empty());
    }

    #[cfg(feature = "ruby")]
    #[test]
    fn cache_theo_file_va_lam_moi_khi_doi() {
        let d = sample();
        let engine = Engine::load(d.path()).unwrap();
        let mut reg = Registry::open(&engine).unwrap();
        let first = reg.refresh(&engine).unwrap().clone();
        assert_eq!(first.parsed, first.files);
        let path = git::git_path(d.path(), CACHE_FILE).unwrap();
        assert!(path.is_file());
        // File cache được bảo vệ khỏi AI.
        assert!(engine.is_protected_at(&path.to_string_lossy(), d.path()));
        // Process mới: đọc cache, không parse lại gì.
        let mut again = Registry::open(&engine).unwrap();
        let r = again.refresh(&engine).unwrap();
        assert_eq!((r.parsed, r.files), (0, first.files));
        assert!(again.note().is_none(), "{:?}", again.note());
        // Đổi một file (kích thước khác) -> chỉ file đó; xoá một file -> bỏ khỏi kho.
        write(
            d.path(),
            "app/models/user.rb",
            "class User\n  def owner?\n  end\nend\n",
        );
        std::fs::remove_file(d.path().join("ios/Perm.swift")).unwrap();
        let r = again.refresh(&engine).unwrap();
        assert_eq!((r.parsed, r.removed), (1, 1));
        let syms: Vec<&str> = again
            .symbols_of("app/models/user.rb")
            .unwrap()
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        assert_eq!(syms, ["User", "owner?"]);
        // Cache hỏng: dựng lại và báo.
        std::fs::write(&path, "{x").unwrap();
        let mut broken = Registry::open(&engine).unwrap();
        let r = broken.refresh(&engine).unwrap();
        assert!(r.discarded.as_deref().unwrap().contains("cache hỏng"));
        assert_eq!(r.parsed, r.files);
    }

    #[cfg(unix)]
    #[test]
    fn git_chi_doc_thi_bao_ro_va_van_tra_loi() {
        let d = sample();
        let engine = Engine::load(d.path()).unwrap();
        let path = git::git_path(d.path(), CACHE_FILE).unwrap();
        // File tạm của lần ghi đã có sẵn: ghi thất bại như khi `.git` chỉ đọc (test chạy bằng root
        // trong Docker nên chmod không chặn được).
        std::fs::write(
            path.with_extension(format!("tmp{}", std::process::id())),
            "",
        )
        .unwrap();
        let mut reg = Registry::open(&engine).unwrap();
        let text = find_reuse_text(
            &engine,
            &mut reg,
            &Query {
                text: "permission",
                kind: None,
                scope: None,
                limit: 5,
                exclude: None,
                strong: false,
            },
        )
        .unwrap();
        assert!(text.contains("permissionDenied"), "{text}");
        assert!(text.contains("cache tắt: không ghi được"), "{text}");
        assert!(matches!(reg.cache, CacheState::Off(_)));
        assert!(!path.exists());
    }

    #[test]
    fn khong_phai_repo_git_thi_khong_co_cache() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "a.swift", "func load() {}\n");
        let engine = Engine::load(d.path()).unwrap();
        let mut reg = Registry::open(&engine).unwrap();
        reg.refresh(&engine).unwrap();
        assert!(reg.note().unwrap().contains("không phải repo git"));
        assert_eq!(reg.last.symbols, 1);
    }

    #[test]
    fn cau_hinh_reuse_sai_duong_dan_bao_loi_ro() {
        let d = repo();
        write(d.path(), "app/helpers/a.rb", "x\n");
        write(d.path(), "web/src/utils/a.ts", "x\n");
        write(
            d.path(),
            ".aiguard.yml",
            "version: 1\nreuse_roots: [app/helpers, 'app/*/concerns']\nworkspaces:\n  - path: web\n    reuse_roots: [src/utils]\n    golden_examples: {util: src/utils/a.ts}\n",
        );
        let engine = Engine::load(d.path()).unwrap();
        let cfg = ReuseConfig::load(&engine).unwrap();
        assert_eq!(
            cfg.root_list,
            ["app/helpers", "app/*/concerns", "web/src/utils"]
        );
        assert!(cfg.in_root("web/src/utils/a.ts") && !cfg.in_root("web/src/a.ts"));
        assert_eq!(
            cfg.golden,
            [("web".into(), "util".into(), "web/src/utils/a.ts".into())]
        );
        for (body, want) in [
            (
                "reuse_roots: [app/khong_co]\n",
                "reuse_roots: `app/khong_co`",
            ),
            ("reuse_roots: ['../x']\n", "không hợp lệ"),
            ("reuse_roots: ['lib/*']\n", "`lib/*`"),
            (
                "golden_examples: {controller: app/x.rb}\n",
                "golden_examples.controller: file `app/x.rb` không tồn tại",
            ),
        ] {
            write(d.path(), ".aiguard.yml", &format!("version: 1\n{body}"));
            let engine = Engine::load(d.path()).unwrap();
            let err = format!("{:#}", ReuseConfig::load(&engine).err().unwrap());
            assert!(err.contains(want), "{body}: {err}");
        }
    }

    #[test]
    fn goi_y_reuse_roots_chi_thu_muc_co_that() {
        let files: Vec<String> = [
            "Gemfile",
            "app/helpers/a_helper.rb",
            "app/services/b.rb",
            "app/models/concerns/c.rb",
            "lib/tasks/x.rake",
            "web/package.json",
            "web/src/components/A.vue",
            "web/src/composables/useA.ts",
            "web/src/components/test/x.ts",
            "api/Services/UserService.cs",
            "api/tests/helpers/h.cs",
            "py/mypkg/__init__.py",
            "py/tests/__init__.py",
            "app/assets/images/common/a.png",
            "web/src/lims/feature/composables/useB.ts",
        ]
        .map(String::from)
        .to_vec();
        let got = suggest_roots(&files, &[String::new(), "web".into(), "py".into()]);
        assert_eq!(
            got,
            [
                "api/Services",
                "app/helpers",
                "app/models/concerns",
                "app/services",
                "lib",
                "py/mypkg",
                "web/src/components",
                "web/src/composables",
                "web/src/lims/feature/composables",
            ]
        );
    }
}
