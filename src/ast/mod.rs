//! Lớp AST (tree-sitter): khai báo trong file (outline / đọc đúng một symbol) và chỗ dùng một tên
//! trong repo (references).
//!
//! - Mỗi grammar là một `Spec` trong `src/ast/<id>.rs`, bật theo cargo feature của module ngôn ngữ
//!   tương ứng (`ruby`, `javascript` (gồm TypeScript / TSX / Vue), `python`, `go`, `php`, `rust`).
//! - Ngôn ngữ có grammar thì luôn dùng cây tree-sitter trả về: tree-sitter chịu lỗi cú pháp (đoạn hỏng
//!   thành node `ERROR`, phần còn lại vẫn đúng), nên không có chuyện "parse lỗi thì quay về regex".
//!   Ngôn ngữ không có grammar thì `symbols` trả `None` để nơi gọi chọn đường regex một cách tường minh.
//! - Chỗ dùng chỉ tính node định danh (identifier, constant, symbol Ruby...), nên chữ trùng trong
//!   comment và chuỗi không bị tính.
//!
//! Thêm grammar: tạo `src/ast/<id>.rs` khai báo `pub static SPEC`, thêm crate grammar vào feature
//! trong Cargo.toml, rồi nối đuôi / id ngôn ngữ trong `host` bên dưới.

// Bản build không có grammar nào (`--no-default-features`): phần dựng symbol vẫn biên dịch để nơi gọi
// không phải rẽ nhánh theo feature, chỉ là không bao giờ được gọi tới.
#![cfg_attr(
    not(any(
        feature = "ruby",
        feature = "javascript",
        feature = "python",
        feature = "go",
        feature = "php",
        feature = "rust"
    )),
    allow(dead_code)
)]

#[cfg(feature = "go")]
mod go;
#[cfg(feature = "javascript")]
mod javascript;
pub mod metrics;
#[cfg(feature = "php")]
mod php;
#[cfg(feature = "python")]
mod python;
#[cfg(feature = "ruby")]
mod ruby;
#[cfg(feature = "rust")]
mod rust;

use anyhow::{Context, Result, bail};
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use tree_sitter::{Language, Node, Parser, Tree};

/// Loại khai báo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Module,
    Class,
    Struct,
    Interface,
    Trait,
    Enum,
    /// Khối `impl` của Rust (tên = kiểu được impl).
    Impl,
    Function,
    Method,
    /// Hàm tên viết hoa trong JS / TS (component React / Vue, hoặc hàm dựng).
    Component,
    Const,
    Type,
    Macro,
}

impl Kind {
    #[cfg_attr(not(test), allow(dead_code))] // dùng cho kho symbol sau này và test
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Module => "module",
            Kind::Class => "class",
            Kind::Struct => "struct",
            Kind::Interface => "interface",
            Kind::Trait => "trait",
            Kind::Enum => "enum",
            Kind::Impl => "impl",
            Kind::Function => "function",
            Kind::Method => "method",
            Kind::Component => "component",
            Kind::Const => "const",
            Kind::Type => "type",
            Kind::Macro => "macro",
        }
    }
}

/// Một khai báo trong file. Số dòng tính từ 1, `end_line` tính cả dòng cuối.
#[derive(Clone, Debug)]
pub struct Symbol {
    pub kind: Kind,
    /// Tên như viết trong code (`self.find` cho method lớp Ruby, `Admin::User` cho class lồng tên).
    pub name: String,
    /// Đường dẫn các khối chứa (class / module / impl...), nối bằng `sep` của ngôn ngữ.
    pub container: Option<String>,
    /// Phân cách giữa container và tên (`::` cho Ruby / PHP / Rust, `.` cho ngôn ngữ khác).
    pub sep: &'static str,
    /// Dòng đầu của cả khối (gồm decorator Python, `export`).
    pub start_line: usize,
    pub end_line: usize,
    /// Dòng chứa tên khai báo.
    pub line: usize,
    /// Nội dung dòng chứa tên (bỏ khoảng trắng cuối).
    pub signature: String,
    /// Vị trí byte của tên trong file: chỗ dùng trùng vị trí này là chỗ định nghĩa.
    pub name_bytes: Range<usize>,
}

impl Symbol {
    /// Tên đầy đủ: container + tên.
    pub fn qualified(&self) -> String {
        match &self.container {
            Some(c) => format!("{c}{}{}", self.sep, self.name),
            None => self.name.clone(),
        }
    }

    /// `query` khớp symbol này: trùng tên, hoặc là đuôi của tên đầy đủ, viết theo `.`, `::`, `#`
    /// hay `->` đều được (`find`, `User.find`, `User::find`, `Engine::check`). `self` bị bỏ qua để
    /// `self.find` và `User.find` cùng chỉ method lớp.
    pub fn matches(&self, query: &str) -> bool {
        if query == self.name || query == self.qualified() {
            return true;
        }
        let want = segments(query);
        let qualified = self.qualified();
        let have = segments(&qualified);
        !want.is_empty() && have.ends_with(&want)
    }
}

fn segments(s: &str) -> Vec<&str> {
    s.split(['.', ':', '#', '\\'])
        .flat_map(|p| p.split("->"))
        .filter(|p| !p.is_empty() && *p != "self")
        .collect()
}

/// Ngữ cảnh khi duyệt cây: đang nằm trong khối nào.
#[derive(Clone, Default)]
pub(crate) struct Ctx {
    pub container: Option<String>,
    /// Con trực tiếp của class / module / impl / trait (hàm ở đây là method).
    pub in_type: bool,
    /// Nằm trong thân một hàm: biến cục bộ, hàm lồng (callback) không phải khai báo của file.
    pub in_function: bool,
}

/// Một node là khai báo (kết quả `classify` của grammar).
pub(crate) struct Decl<'t> {
    pub kind: Kind,
    pub name: String,
    pub name_node: Node<'t>,
    /// Node phủ cả khối (để đọc symbol): thường là chính node, có khi là node cha (`export`,
    /// decorator).
    pub range: Node<'t>,
    /// Node mở đầu khối, mặc định là `range`; Rust lấy cả attribute / doc comment đứng trước.
    pub first: Node<'t>,
    /// Ghi đè container (method Go thuộc kiểu receiver, không thuộc khối bao ngoài).
    pub container: Option<String>,
    /// Con của node nằm trong container mới có đoạn tên này (class, module, impl...).
    pub scope: Option<String>,
}

impl<'t> Decl<'t> {
    pub fn new(kind: Kind, name: String, name_node: Node<'t>, range: Node<'t>) -> Self {
        Self {
            kind,
            name,
            name_node,
            range,
            first: range,
            container: None,
            scope: None,
        }
    }

    /// Con của node nằm trong container có thêm đoạn tên này (class, module, hàm...).
    pub fn scoped(mut self) -> Self {
        self.scope = Some(self.name.clone());
        self
    }
}

/// Một grammar: cách nhận khai báo và node định danh.
pub(crate) struct Spec {
    pub id: &'static str,
    pub language: fn() -> Language,
    pub sep: &'static str,
    /// Node định danh tính là chỗ dùng: (kind, tiền tố bỏ đi trước khi so tên). Ví dụ symbol Ruby
    /// `:name` có tiền tố `:`.
    pub idents: &'static [(&'static str, &'static str)],
    /// Node mở thân hàm (kể cả hàm ẩn danh, closure).
    pub functions: &'static [&'static str],
    pub classify: for<'t> fn(Node<'t>, &str, &Ctx) -> Option<Decl<'t>>,
}

/// Text của node (cây sinh từ `src` nên luôn là UTF-8 hợp lệ ở biên node trừ khi grammar cắt giữa
/// ký tự; khi đó trả chuỗi rỗng, tên rỗng bị bỏ qua).
pub(crate) fn text<'s>(node: Node, src: &'s str) -> &'s str {
    src.get(node.byte_range()).unwrap_or("")
}

/// Cách đọc một file: cả file bằng một grammar, hay chỉ các khối `<script>` (Vue / Svelte).
enum Host {
    Plain(&'static Spec),
    #[cfg(feature = "javascript")]
    Script,
}

fn host(path: &str) -> Option<Host> {
    // Chỉ grammar Rust và TSX cần đuôi file.
    #[cfg_attr(
        not(any(feature = "rust", feature = "javascript")),
        allow(unused_variables)
    )]
    let ext = path.rsplit('/').next()?.rsplit_once('.').map(|(_, e)| e);
    // Rust nhận theo đuôi: bảng ngôn ngữ chung có `rust` nhưng chưa có module riêng.
    #[cfg(feature = "rust")]
    if ext == Some("rs") {
        return Some(Host::Plain(&rust::SPEC));
    }
    match crate::lang::detect(path)?.id {
        #[cfg(feature = "ruby")]
        "ruby" => Some(Host::Plain(&ruby::SPEC)),
        #[cfg(feature = "javascript")]
        "javascript" => Some(Host::Plain(&javascript::JAVASCRIPT)),
        #[cfg(feature = "javascript")]
        "typescript" if ext == Some("tsx") => Some(Host::Plain(&javascript::TSX)),
        #[cfg(feature = "javascript")]
        "typescript" => Some(Host::Plain(&javascript::TYPESCRIPT)),
        #[cfg(feature = "javascript")]
        "vue" => Some(Host::Script),
        #[cfg(feature = "python")]
        "python" => Some(Host::Plain(&python::SPEC)),
        #[cfg(feature = "go")]
        "go" => Some(Host::Plain(&go::SPEC)),
        #[cfg(feature = "php")]
        "php" => Some(Host::Plain(&php::SPEC)),
        _ => None,
    }
}

/// File này có grammar AST trong bản build.
pub fn has_grammar(path: &str) -> bool {
    host(path).is_some()
}

/// Id các grammar có trong bản build (để báo cho người dùng).
pub fn grammar_ids() -> Vec<&'static str> {
    let mut ids: Vec<&'static str> = vec![
        #[cfg(feature = "ruby")]
        "ruby",
        #[cfg(feature = "javascript")]
        "javascript",
        #[cfg(feature = "javascript")]
        "typescript",
        #[cfg(feature = "javascript")]
        "vue",
        #[cfg(feature = "python")]
        "python",
        #[cfg(feature = "go")]
        "go",
        #[cfg(feature = "php")]
        "php",
        #[cfg(feature = "rust")]
        "rust",
    ];
    ids.sort_unstable();
    ids
}

/// Một đoạn của file được parse bằng một grammar; vị trí trong đoạn cộng `byte_offset` / `row_offset`
/// ra vị trí trong file.
struct Unit<'a> {
    spec: &'static Spec,
    src: &'a str,
    byte_offset: usize,
    row_offset: usize,
}

fn units<'a>(path: &str, text: &'a str) -> Option<Vec<Unit<'a>>> {
    Some(match host(path)? {
        Host::Plain(spec) => vec![Unit {
            spec,
            src: text,
            byte_offset: 0,
            row_offset: 0,
        }],
        #[cfg(feature = "javascript")]
        Host::Script => javascript::script_blocks(text)
            .into_iter()
            .map(|(spec, range)| Unit {
                spec,
                src: &text[range.clone()],
                byte_offset: range.start,
                row_offset: text[..range.start].matches('\n').count(),
            })
            .collect(),
    })
}

fn parse(spec: &Spec, src: &str) -> Result<Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(&(spec.language)())
        .with_context(|| format!("nạp grammar tree-sitter `{}`", spec.id))?;
    // Không đặt timeout / cờ huỷ nên `None` chỉ xảy ra khi có lỗi nội bộ của tree-sitter.
    parser
        .parse(src, None)
        .with_context(|| format!("tree-sitter `{}` không trả cây cú pháp", spec.id))
}

/// Khai báo của file theo AST. `None` = ngôn ngữ không có grammar trong bản build (nơi gọi tự chọn
/// cách khác); có grammar thì luôn là kết quả của tree-sitter.
pub fn symbols(path: &str, text: &str) -> Option<Result<Vec<Symbol>>> {
    each_unit(path, text, collect_symbols, |s: &Symbol| s)
}

/// Parse từng đoạn của file rồi gom kết quả của `f`, xếp theo vị trí tên khai báo (`symbol_of`).
/// `None` = không có grammar.
fn each_unit<T>(
    path: &str,
    text: &str,
    mut f: impl FnMut(&Unit, &Tree, &str, &[usize], &mut Vec<T>),
    symbol_of: impl Fn(&T) -> &Symbol,
) -> Option<Result<Vec<T>>> {
    let units = units(path, text)?;
    Some((|| {
        let starts = line_starts(text);
        let mut out = Vec::new();
        for u in &units {
            let tree = parse(u.spec, u.src)?;
            f(u, &tree, text, &starts, &mut out);
        }
        out.sort_by_key(|x| {
            let s = symbol_of(x);
            (s.line, s.name_bytes.start)
        });
        Ok(out)
    })())
}

fn line_starts(text: &str) -> Vec<usize> {
    std::iter::once(0)
        .chain(text.match_indices('\n').map(|(i, _)| i + 1))
        .collect()
}

fn line_text<'a>(text: &'a str, starts: &[usize], row: usize) -> &'a str {
    let Some(&s) = starts.get(row) else {
        return "";
    };
    let e = starts.get(row + 1).map_or(text.len(), |&e| e - 1);
    text[s..e].trim_end()
}

fn collect_symbols(u: &Unit, tree: &Tree, text: &str, starts: &[usize], out: &mut Vec<Symbol>) {
    walk_decls(u, tree, text, starts, |s, _| out.push(s));
}

/// Duyệt cây, gọi `f` cho mọi khai báo có tên: (symbol, node khai báo của grammar).
fn walk_decls<'t>(
    u: &Unit,
    tree: &'t Tree,
    text: &str,
    starts: &[usize],
    mut f: impl FnMut(Symbol, &Decl<'t>),
) {
    let mut ctxs = vec![Ctx::default()];
    // Duyệt bằng stack thay vì đệ quy: code lồng rất sâu (mảng dữ liệu lớn) không tràn stack.
    let mut stack = vec![(tree.root_node(), 0usize)];
    let mut cursor = tree.walk();
    while let Some((node, ci)) = stack.pop() {
        let mut child = None;
        if let Some(d) = (u.spec.classify)(node, u.src, &ctxs[ci]) {
            let ctx = &ctxs[ci];
            let container = d.container.clone().or_else(|| ctx.container.clone());
            if !d.name.is_empty() {
                let row = d.name_node.start_position().row + u.row_offset;
                let end = d.range.end_position();
                // Node kết thúc ở cột 0 (sau dấu xuống dòng) thì dòng cuối là dòng trước đó.
                let end_row = if end.column == 0 && end.row > d.range.start_position().row {
                    end.row - 1
                } else {
                    end.row
                };
                let sym = Symbol {
                    kind: d.kind,
                    name: d.name.clone(),
                    container: container.clone(),
                    sep: u.spec.sep,
                    start_line: d.first.start_position().row + u.row_offset + 1,
                    end_line: end_row + u.row_offset + 1,
                    line: row + 1,
                    signature: line_text(text, starts, row).to_string(),
                    name_bytes: d.name_node.start_byte() + u.byte_offset
                        ..d.name_node.end_byte() + u.byte_offset,
                };
                f(sym, &d);
            }
            if let Some(seg) = d.scope {
                child = Some(Ctx {
                    container: Some(match &container {
                        Some(c) => format!("{c}{}{seg}", u.spec.sep),
                        None => seg,
                    }),
                    // Thân hàm: `in_function` được bật ngay dưới đây.
                    in_type: true,
                    in_function: false,
                });
            }
        }
        if u.spec.functions.contains(&node.kind()) {
            let base = child.unwrap_or_else(|| ctxs[ci].clone());
            child = Some(Ctx {
                in_function: true,
                ..base
            });
        }
        let ci = match child {
            Some(c) => {
                ctxs.push(c);
                ctxs.len() - 1
            }
            None => ci,
        };
        for ch in node.named_children(&mut cursor) {
            stack.push((ch, ci));
        }
    }
}

/// Một chỗ dùng tên trong file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Occurrence {
    pub file: String,
    pub line: usize,
    /// Nội dung dòng (bỏ khoảng trắng hai đầu, tối đa 200 ký tự).
    pub text: String,
    /// Dòng này là chỗ khai báo `name` (class, hàm, hằng...).
    pub definition: bool,
    /// Tên đầy đủ của khai báo nhỏ nhất chứa chỗ dùng (hàm / method gọi tới `name`), để biết ngay
    /// hàm nào bị ảnh hưởng mà không phải mở file. Chỗ định nghĩa và chỗ dùng ở cấp file: `None`.
    pub enclosing: Option<String>,
}

/// Khai báo nhỏ nhất (ít dòng nhất) bao dòng `line`.
fn enclosing_symbol(decls: &[Symbol], line: usize) -> Option<String> {
    decls
        .iter()
        .filter(|s| s.start_line <= line && line <= s.end_line)
        .min_by_key(|s| (s.end_line - s.start_line, std::cmp::Reverse(s.start_line)))
        .map(Symbol::qualified)
}

/// Tên cần tìm từ cách viết của người dùng: lấy đoạn cuối (`User::find` -> `find`), bỏ `$` của
/// biến PHP. Tên phải là một định danh (không khoảng trắng / ký tự lạ).
pub fn ident_of(query: &str) -> Result<&str> {
    let q = query.trim();
    let last = q
        .rsplit(['.', ':', '#', '\\'])
        .next()
        .unwrap_or(q)
        .rsplit("->")
        .next()
        .unwrap_or(q);
    let name = last.strip_prefix('$').unwrap_or(last);
    let ok = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '@' | '?' | '!' | '='));
    if !ok {
        bail!("`{query}` không phải một tên (class, hàm, biến...)");
    }
    Ok(name)
}

/// Chỗ dùng `name` trong một file: (dòng, là chỗ định nghĩa). Mỗi dòng một mục. `None` = không có
/// grammar.
pub fn occurrences(path: &str, text: &str, name: &str) -> Option<Result<Vec<(usize, bool)>>> {
    let units = units(path, text)?;
    Some((|| {
        let mut hits: Vec<(usize, bool)> = Vec::new();
        for u in &units {
            if !u.src.contains(name) {
                continue;
            }
            let tree = parse(u.spec, u.src)?;
            let found = idents_in(u, &tree, name);
            if found.is_empty() {
                continue;
            }
            // Chỉ dựng danh sách khai báo khi có chỗ dùng, để đánh dấu chỗ định nghĩa.
            let mut defs = Vec::new();
            collect_symbols(u, &tree, text, &line_starts(text), &mut defs);
            let defs: Vec<Range<usize>> = defs
                .into_iter()
                .filter(|s| s.kind != Kind::Impl)
                .map(|s| s.name_bytes)
                .collect();
            for (row, bytes) in found {
                let def = defs
                    .iter()
                    .any(|d| d.start <= bytes.start && bytes.end == d.end);
                match hits.iter_mut().find(|(r, _)| *r == row + 1) {
                    Some(h) => h.1 |= def,
                    None => hits.push((row + 1, def)),
                }
            }
        }
        hits.sort_unstable();
        Ok(hits)
    })())
}

/// Node định danh có text bằng `name`: (dòng tính từ 0 trong file, vị trí byte trong file).
fn idents_in(u: &Unit, tree: &Tree, name: &str) -> Vec<(usize, Range<usize>)> {
    let mut out = Vec::new();
    let mut cursor = tree.walk();
    'walk: loop {
        let node = cursor.node();
        let r = node.byte_range();
        // So độ dài trước: loại gần hết node mà không cần so kind.
        if r.len() >= name.len()
            && r.len() <= name.len() + 1
            && let Some((_, prefix)) = u.spec.idents.iter().find(|(k, _)| *k == node.kind())
            && u.src[r.clone()].strip_prefix(prefix) == Some(name)
        {
            out.push((
                node.start_position().row + u.row_offset,
                r.start + u.byte_offset..r.end + u.byte_offset,
            ));
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                continue 'walk;
            }
            if !cursor.goto_parent() {
                break 'walk;
            }
        }
    }
    out
}

/// Giới hạn khi tìm chỗ dùng.
pub struct RefOptions {
    /// File lớn hơn thì bỏ qua (và liệt kê trong `too_large`).
    pub max_file_bytes: u64,
    /// Số mục trả về tối đa (chỗ định nghĩa xếp trước).
    pub limit: usize,
}

/// Kết quả tìm chỗ dùng.
pub struct Refs {
    /// Tối đa `limit` mục: chỗ định nghĩa trước, rồi theo file / dòng.
    pub hits: Vec<Occurrence>,
    /// Tổng số dòng có chỗ dùng (trước khi cắt theo `limit`).
    pub total: usize,
    pub definitions: usize,
    /// Số file có chỗ dùng.
    pub files: usize,
    /// Số file có grammar đã xét.
    pub scanned: usize,
    pub too_large: Vec<String>,
}

/// Chỗ dùng `name` (đã qua `ident_of`) trong các file `files` (đường dẫn tương đối từ `root`, đã lọc
/// .gitignore / `ignore` ở nơi gọi). Chỉ xét file có grammar; chạy song song theo số CPU.
pub fn references(root: &Path, files: &[String], name: &str, opts: &RefOptions) -> Result<Refs> {
    let load = |f: &str| -> Result<Option<Vec<u8>>> {
        let path = root.join(f);
        let meta = std::fs::metadata(&path).with_context(|| format!("đọc {}", path.display()))?;
        if meta.len() > opts.max_file_bytes {
            return Ok(None);
        }
        std::fs::read(&path)
            .map(Some)
            .with_context(|| format!("đọc {}", path.display()))
    };
    references_with(files, name, opts, &load)
}

/// Như `references`, nội dung file lấy qua `load` (`None` = file quá lớn, bỏ qua): dùng để tìm ở một
/// commit (`rev`) mà không cần checkout.
pub fn references_with(
    files: &[String],
    name: &str,
    opts: &RefOptions,
    load: &(dyn Fn(&str) -> Result<Option<Vec<u8>>> + Sync),
) -> Result<Refs> {
    let files: Vec<&String> = files.iter().filter(|f| has_grammar(f)).collect();
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .clamp(1, 8);
    type Part = (Vec<Occurrence>, Vec<String>);
    let parts: Vec<Result<Part>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(|| -> Result<Part> {
                    let mut hits = Vec::new();
                    let mut too_large = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(&f) = files.get(i) else { break };
                        let Some(bytes) = load(f)? else {
                            too_large.push(f.clone());
                            continue;
                        };
                        // Lọc nhanh theo chữ trước khi parse: file không chứa tên thì không có chỗ dùng.
                        if !contains(&bytes, name.as_bytes()) {
                            continue;
                        }
                        let text = crate::engine::decode(bytes);
                        // `files` đã lọc theo `has_grammar` nên luôn có grammar.
                        let Some(found) = occurrences(f, &text, name) else {
                            continue;
                        };
                        let found = found.with_context(|| format!("parse `{f}`"))?;
                        if found.is_empty() {
                            continue;
                        }
                        let decls = symbols(f, &text)
                            .transpose()
                            .with_context(|| format!("parse `{f}`"))?
                            .unwrap_or_default();
                        let lines: Vec<&str> = text.lines().collect();
                        for (line, definition) in found {
                            let t = lines.get(line - 1).map_or("", |l| l.trim());
                            hits.push(Occurrence {
                                file: f.clone(),
                                line,
                                text: t.chars().take(200).collect(),
                                definition,
                                enclosing: (!definition)
                                    .then(|| enclosing_symbol(&decls, line))
                                    .flatten(),
                            });
                        }
                    }
                    Ok((hits, too_large))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("lỗi nội bộ (panic) khi tìm chỗ dùng")))
            })
            .collect()
    });
    let mut hits = Vec::new();
    let mut too_large = Vec::new();
    for p in parts {
        let (h, t) = p?;
        hits.extend(h);
        too_large.extend(t);
    }
    hits.sort_by(|a, b| (!a.definition, &a.file, a.line).cmp(&(!b.definition, &b.file, b.line)));
    too_large.sort();
    let mut seen = std::collections::HashSet::new();
    let file_count = hits.iter().filter(|h| seen.insert(&h.file)).count();
    let total = hits.len();
    let definitions = hits.iter().filter(|h| h.definition).count();
    hits.truncate(opts.limit);
    Ok(Refs {
        hits,
        total,
        definitions,
        files: file_count,
        scanned: files.len(),
        too_large,
    })
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    let Some((&first, rest)) = needle.split_first() else {
        return true;
    };
    hay.iter()
        .enumerate()
        .any(|(i, &b)| b == first && hay.get(i + 1..i + 1 + rest.len()) == Some(rest))
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;

    /// (dòng, tên đầy đủ, kind) của mọi khai báo, để so gọn trong test.
    pub fn outline(path: &str, text: &str) -> Vec<(usize, String, &'static str)> {
        symbols(path, text)
            .expect("có grammar")
            .unwrap()
            .into_iter()
            .map(|s| (s.line, s.qualified(), s.kind.as_str()))
            .collect()
    }

    /// Khoảng dòng (đầu, cuối) của symbol đầu tiên khớp `query`.
    pub fn range(path: &str, text: &str, query: &str) -> (usize, usize) {
        let s = symbols(path, text)
            .expect("có grammar")
            .unwrap()
            .into_iter()
            .find(|s| s.matches(query))
            .unwrap_or_else(|| panic!("không thấy {query}"));
        (s.start_line, s.end_line)
    }

    pub fn refs(path: &str, text: &str, name: &str) -> Vec<(usize, bool)> {
        occurrences(path, text, name).expect("có grammar").unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ten_tu_cach_viet_cua_nguoi_dung() {
        assert_eq!(ident_of("User::find").unwrap(), "find");
        assert_eq!(ident_of("user.valid?").unwrap(), "valid?");
        assert_eq!(ident_of("$total").unwrap(), "total");
        assert_eq!(ident_of("@name").unwrap(), "@name");
        assert_eq!(ident_of("$this->save").unwrap(), "save");
        assert!(ident_of("a b").is_err());
        assert!(ident_of("").is_err());
    }

    #[test]
    fn so_khop_ten_symbol() {
        let s = Symbol {
            kind: Kind::Method,
            name: "self.find".into(),
            container: Some("Admin::User".into()),
            sep: "::",
            start_line: 1,
            end_line: 2,
            line: 1,
            signature: String::new(),
            name_bytes: 0..1,
        };
        for q in [
            "find",
            "self.find",
            "User.find",
            "Admin::User.find",
            "User#find",
        ] {
            assert!(s.matches(q), "{q}");
        }
        for q in ["fin", "Post.find", "User"] {
            assert!(!s.matches(q), "{q}");
        }
    }

    #[test]
    fn tim_chuoi_byte() {
        assert!(contains(b"abc Engine x", b"Engine"));
        assert!(!contains(b"Engin", b"Engine"));
        assert!(contains(b"x", b""));
    }

    #[test]
    fn file_khong_co_grammar_tra_none() {
        assert!(symbols("a.sql", "select 1").is_none());
        assert!(occurrences("README.md", "x", "x").is_none());
        assert!(!has_grammar("a.cs"));
    }
}
