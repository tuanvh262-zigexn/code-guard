//! Code chết do thay đổi thêm vào: hàm / method / class / hằng mới mà cả repo không chỗ nào dùng.
//!
//! Chỉ xét symbol MỚI (có trong bản mới, không có trong bản cũ của file), không quét nợ cũ.
//! Cố ý thận trọng (bỏ sót hơn bắt nhầm):
//! - Chỗ dùng ở file có grammar tính theo AST (định danh, symbol Ruby `:name`, khoá `name:`), cộng
//!   thêm tên nằm sát dấu nháy (`send("name")`, `'name'`) vì gọi động hay viết như vậy.
//! - File không có grammar (view `.erb` / `.haml` / `.slim`, YAML cấu hình job, template...) tính
//!   theo chữ: tên đứng riêng (ranh giới từ) trên dòng không phải comment. Phần template của file
//!   Vue / Svelte cũng tính theo chữ.
//! - Class / struct / component còn tính dạng snake_case / kebab-case (`has_many :user_profiles`,
//!   `<user-profile>`).
//! - Không báo: file điểm vào (`deadcode.entrypoints`), tên framework tự gọi (`entry_names`), hàm
//!   có decorator / attribute (`@app.route`, `#[test]`), `export default`, tên Go viết hoa (export
//!   của package), method trong `impl Trait for X` của Rust, method `__x__`.
//! - Không thấy được: tên ghép chuỗi (`send("find_#{x}")`, `getattr(o, "a" + b)`), `method_missing`.

use super::{Changed, Ctx, Site, finding, repo_texts};
use crate::ast::{self, Kind, Symbol};
use crate::finding::Finding;
use crate::lang;
use anyhow::{Context, Result};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

pub const ID: &str = "quality.deadcode";

struct Candidate<'a> {
    change: &'a Changed<'a>,
    symbol: Symbol,
    /// Tên tìm chỗ dùng (bỏ `self.`, `=` của setter Ruby).
    name: String,
    /// Tên đứng riêng hoặc sát dấu nháy (gọi động).
    quoted: Regex,
    /// Dạng tên tìm theo chữ ở mọi file: tên, và snake / kebab-case của class.
    words: Regex,
    /// Chuỗi cho thấy tên được ghép động: `"register_#{`, `` `set_${ ``, `"Ns::#{`...
    dynamic: Vec<String>,
    /// Lớp cha của class chứa method (`class X < Y`, `extends Y`, `class X(Y)`): (tên, regex tìm
    /// chỗ định nghĩa). Lớp cha không định nghĩa trong repo (của gem / framework) thì method có
    /// thể là override được thư viện gọi, không báo.
    superclass: Option<(String, Regex)>,
}

/// Lớp cha trong dòng khai báo class (Ruby `<`, JS / TS / PHP `extends`, Python `(Base)`).
fn superclass_of(signature: &str) -> Option<String> {
    let t = signature.trim();
    let raw = if let Some((_, r)) = t.split_once(" extends ") {
        r
    } else if t.starts_with("class ") && t.contains(" < ") {
        t.split_once(" < ")?.1
    } else if t.starts_with("class ") && t.contains('(') {
        t.split_once('(')?.1
    } else {
        return None;
    };
    let name = raw
        .split(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | ':' | '.' | '\\')))
        .next()?
        .rsplit([':', '.', '\\'])
        .next()?;
    (!name.is_empty() && name != "object").then(|| name.to_string())
}

/// Dấu hiệu tên được ghép động: tiền tố tới mỗi `_` đứng trước phần nội suy / nối chuỗi
/// (`send("register_#{key}")`, `` this[`set_${k}`] ``, `"set_" + k`, f-string `f"set_{k}"`), hoặc hậu
/// tố sau phần nội suy (`"#{key}_enabled?"`).
fn dynamic_markers(name: &str, namespace: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    for (i, _) in name.match_indices('_') {
        if i > 0 {
            let p = &name[..=i];
            for tail in ["#{", "${", "{", "\"", "'", "%"] {
                out.push(format!("{p}{tail}"));
            }
        }
        if i > 0 && i + 1 < name.len() {
            out.push(format!("}}{}", &name[i..]));
        }
    }
    if let Some(ns) = namespace {
        out.push(format!("{ns}::#{{"));
        out.push(format!("{ns}::\""));
    }
    out
}

/// `UserProfile` -> `user_profile`.
fn snake(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// Ký tự không thuộc tên (ranh giới từ cho cả `?` / `!` của Ruby).
const B: &str = "[^A-Za-z0-9_$@?!]";

fn word_re(forms: &[String]) -> Result<Regex> {
    let alt: Vec<String> = forms.iter().map(|f| regex::escape(f)).collect();
    Ok(Regex::new(&format!(
        r"(?:^|[^A-Za-z0-9_$@])(?:{})(?:{B}|$)",
        alt.join("|")
    ))?)
}

/// Có decorator / attribute giữa dòng đầu khối và dòng tên (`@app.route`, `#[test]`).
fn decorated(text: &str, s: &Symbol) -> bool {
    s.start_line < s.line
        && text
            .lines()
            .skip(s.start_line - 1)
            .take(s.line - s.start_line)
            .any(|l| {
                let t = l.trim_start();
                t.starts_with('@') || t.starts_with("#[")
            })
}

/// Symbol có trong bản mới mà bản cũ chưa có (so theo loại + tên đầy đủ, đếm số lần).
fn new_symbols(c: &Changed) -> Result<Option<Vec<Symbol>>> {
    let Some(now) = ast::symbols(c.path, c.new) else {
        return Ok(None);
    };
    let now = now.with_context(|| format!("parse `{}`", c.path))?;
    let before = match c.old.and_then(|o| ast::symbols(c.path, o)) {
        Some(r) => r.with_context(|| format!("parse bản cũ của `{}`", c.path))?,
        None => Vec::new(),
    };
    let mut old: HashMap<(&str, String), usize> = HashMap::new();
    for s in &before {
        *old.entry((s.kind.as_str(), s.qualified())).or_default() += 1;
    }
    let mut out = Vec::new();
    for s in &now {
        match old.get_mut(&(s.kind.as_str(), s.qualified())) {
            Some(n) if *n > 0 => *n -= 1,
            _ => out.push(s.clone()),
        }
    }
    Ok(Some(out))
}

/// Tên tìm chỗ dùng: bỏ `self.` / container, bỏ `=` của setter Ruby. `None` = không phải định
/// danh (toán tử `==`, `[]`...).
fn search_name(s: &Symbol) -> Option<&str> {
    let base = s
        .name
        .rsplit(['.', ':'])
        .next()
        .unwrap_or(&s.name)
        .trim_end_matches('=');
    let ident = !base.is_empty()
        && base
            .chars()
            .all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '$' | '?' | '!'));
    ident.then_some(base)
}

/// Symbol framework / ngôn ngữ tự gọi hoặc là API công khai: không xét.
fn is_entry(s: &Symbol, base: &str, text: &str, lang_id: &str, all: &[Symbol]) -> bool {
    let in_trait_impl = all.iter().any(|t| {
        t.kind == Kind::Impl
            && t.signature.contains(" for ")
            && t.start_line <= s.line
            && s.line <= t.end_line
    });
    matches!(s.kind, Kind::Impl | Kind::Module)
        || base.starts_with("__")
        || (lang_id == "go" && base.starts_with(|ch: char| ch.is_uppercase()))
        || decorated(text, s)
        || s.signature.contains("export default")
        || in_trait_impl
}

/// Dạng tên tìm theo chữ: tên, và với class thêm snake / kebab-case số ít / số nhiều
/// (`has_many :user_profiles`, `<user-profile>`, `render 'user_profiles/x'`).
fn forms(base: &str, class_like: bool) -> Vec<String> {
    let mut forms = vec![base.to_string()];
    if class_like {
        let sn = snake(base);
        for f in [sn.clone(), format!("{sn}s"), format!("{sn}es")] {
            forms.push(f.replace('_', "-"));
            forms.push(f);
        }
        if let Some(stem) = sn.strip_suffix('y') {
            forms.push(format!("{stem}ies"));
        }
    }
    forms.sort();
    forms.dedup();
    forms
}

/// Lớp cha của class gần nhất chứa method `s`, kèm regex tìm chỗ định nghĩa lớp cha.
fn superclass(s: &Symbol, all: &[Symbol]) -> Result<Option<(String, Regex)>> {
    if s.kind != Kind::Method {
        return Ok(None);
    }
    let Some(name) = all
        .iter()
        .filter(|o| {
            o.kind == Kind::Class && o.start_line <= s.start_line && s.end_line <= o.end_line
        })
        .min_by_key(|o| o.end_line - o.start_line)
        .and_then(|o| superclass_of(&o.signature))
    else {
        return Ok(None);
    };
    let re = Regex::new(&format!(
        r"(?:^|[^A-Za-z0-9_])(?:class|interface|trait)\s+(?:[A-Za-z0-9_]+(?:::|\.|\\))*{}(?:[^A-Za-z0-9_]|$)",
        regex::escape(&name)
    ))?;
    Ok(Some((name, re)))
}

fn candidate<'a>(
    c: &'a Changed<'a>,
    s: &Symbol,
    base: &str,
    all: &[Symbol],
) -> Result<Candidate<'a>> {
    let class_like = matches!(
        s.kind,
        Kind::Class | Kind::Struct | Kind::Component | Kind::Interface | Kind::Trait
    );
    let namespace = s
        .container
        .as_deref()
        .filter(|_| class_like)
        .map(|c| c.rsplit([':', '.']).next().unwrap_or(c));
    let e = regex::escape(base);
    Ok(Candidate {
        change: c,
        symbol: s.clone(),
        name: base.to_string(),
        quoted: Regex::new(&format!(
            r#"["'`:/]{e}(?:{B}|$)|(?:^|[^A-Za-z0-9_$@]){e}["'`]"#
        ))?,
        words: word_re(&forms(base, class_like))?,
        dynamic: dynamic_markers(base, namespace),
        superclass: superclass(s, all)?,
    })
}

fn candidates<'a>(ctx: &Ctx, changes: &'a [Changed<'a>]) -> Result<Vec<Candidate<'a>>> {
    let cfg = &ctx.engine.cfg.deadcode;
    let entries = super::globs(&cfg.entrypoints, "deadcode.entrypoints")?;
    let names: HashSet<&str> = cfg.entry_names.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    for c in changes {
        let Some(language) = lang::detect(c.path) else {
            continue;
        };
        if super::is_test_path(c.path) || ctx.engine.is_ignored(c.path) || entries.is_match(c.path)
        {
            continue;
        }
        let Some(fresh) = new_symbols(c)? else {
            continue;
        };
        let inline = super::inline_tests(c.path, c.new)?;
        // Cần cả danh sách symbol của file để biết impl trait / class chứa method.
        let all = match ast::symbols(c.path, c.new) {
            Some(r) => r.with_context(|| format!("parse `{}`", c.path))?,
            None => Vec::new(),
        };
        for s in &fresh {
            let Some(base) = search_name(s) else {
                continue;
            };
            if names.contains(base)
                || super::within(&inline, s.line)
                || is_entry(s, base, c.new, language.id, &all)
            {
                continue;
            }
            out.push(candidate(c, s, base, &all)?);
        }
    }
    Ok(out)
}

/// Số dòng dùng `cand` trong một file (không tính chỗ định nghĩa và thân của chính nó).
/// Trả (số dòng dùng trong code chạy thật, số dòng dùng trong test); `tests` là khối test ngay
/// trong file (Rust `#[cfg(test)] mod`).
fn uses(
    cand: &Candidate,
    rel: &str,
    text: &str,
    tests: &[(usize, usize)],
) -> Result<(usize, usize)> {
    let own = |line: usize| {
        rel == cand.change.path && cand.symbol.start_line <= line && line <= cand.symbol.end_line
    };
    let language = lang::detect(rel);
    let mut lines: HashSet<usize> = HashSet::new();
    // Tìm theo chữ: dạng snake / kebab của class ở mọi file; tên trơn ở file không có grammar và
    // phần template của Vue / Svelte; tên sát dấu nháy ở mọi file.
    let grammar = ast::has_grammar(rel);
    let template = language.is_some_and(|l| l.id == "vue");
    for (i, l) in text.lines().enumerate() {
        let n = i + 1;
        if own(n) || language.is_some_and(|lg| lg.is_comment_line(l)) {
            continue;
        }
        let by_word = if grammar && !template {
            // Ở file có grammar, tên trơn tính bằng AST bên dưới; ở đây chỉ dạng khác của tên.
            cand.words
                .find_iter(l)
                .any(|m| !m.as_str().contains(&cand.name))
        } else {
            cand.words.is_match(l)
        };
        if by_word || cand.quoted.is_match(l) {
            lines.insert(n);
        }
    }
    if grammar && let Some(found) = ast::occurrences(rel, text, &cand.name) {
        for (line, def) in found.with_context(|| format!("parse `{rel}`"))? {
            if !def && !own(line) {
                lines.insert(line);
            }
        }
    }
    let in_tests = lines.iter().filter(|&&n| super::within(tests, n)).count();
    Ok((lines.len() - in_tests, in_tests))
}

/// Kết quả tìm chỗ dùng của mọi ứng viên.
struct Usage {
    /// Có chỗ dùng ngoài test, hoặc dấu hiệu gọi động.
    alive: Vec<AtomicBool>,
    /// Lớp cha có định nghĩa trong repo.
    super_found: Vec<AtomicBool>,
}

impl Usage {
    /// Xét một file cho mọi ứng viên; trả (ứng viên, số dòng dùng) nếu là file test.
    fn file(&self, cands: &[Candidate], rel: &str, text: &str) -> Result<Vec<(usize, usize)>> {
        let is_test = super::is_test_path(rel);
        let inline = super::inline_tests(rel, text)?;
        let mut tests = Vec::new();
        for (i, c) in cands.iter().enumerate() {
            if let Some((name, re)) = &c.superclass
                && !self.super_found[i].load(Ordering::Relaxed)
                && text.contains(name.as_str())
                && re.is_match(text)
            {
                self.super_found[i].store(true, Ordering::Relaxed);
            }
            // Đã thấy chỗ dùng trong code chạy thật thì thôi tìm tiếp cho symbol đó.
            if self.alive[i].load(Ordering::Relaxed) {
                continue;
            }
            if !is_test && c.dynamic.iter().any(|m| text.contains(m.as_str())) {
                self.alive[i].store(true, Ordering::Relaxed);
                continue;
            }
            if !text.contains(c.name.as_str()) && !c.words.is_match(text) {
                continue;
            }
            let (prod, in_test) = uses(c, rel, text, &inline)?;
            if is_test {
                tests.push((i, prod + in_test));
            } else if prod > 0 {
                self.alive[i].store(true, Ordering::Relaxed);
            } else if in_test > 0 {
                tests.push((i, in_test));
            }
        }
        Ok(tests)
    }

    fn dead(&self, cands: &[Candidate], i: usize) -> bool {
        !self.alive[i].load(Ordering::Relaxed)
            && (cands[i].superclass.is_none() || self.super_found[i].load(Ordering::Relaxed))
    }
}

pub fn check(ctx: &Ctx, changes: &[Changed]) -> Result<Vec<Finding>> {
    let Some(sev) = ctx.level(ID, ctx.engine.cfg.deadcode.severity) else {
        return Ok(Vec::new());
    };
    let cands = candidates(ctx, changes)?;
    if cands.is_empty() {
        return Ok(Vec::new());
    }
    let usage = Usage {
        alive: cands.iter().map(|_| AtomicBool::new(false)).collect(),
        super_found: cands.iter().map(|_| AtomicBool::new(false)).collect(),
    };
    let per_file = repo_texts(
        ctx,
        |rel| lang::detect(rel).is_some(),
        |rel, text| {
            let t = usage.file(&cands, rel, text)?;
            Ok((!t.is_empty()).then_some(t))
        },
    )?;
    let mut in_tests = vec![0usize; cands.len()];
    for (i, n) in per_file.into_iter().flat_map(|(_, hits)| hits) {
        in_tests[i] += n;
    }
    let dead: Vec<usize> = (0..cands.len())
        .filter(|&i| usage.dead(&cands, i))
        .collect();
    let dead_refs: Vec<&Candidate> = dead.iter().map(|&i| &cands[i]).collect();
    Ok(dead
        .iter()
        .filter(|&&i| !inside_dead(&cands[i], &dead_refs))
        .filter_map(|&i| report(&cands[i], in_tests[i], sev))
        .collect())
}

/// Class chết thì chỉ báo class, không báo từng method bên trong.
fn inside_dead(c: &Candidate, dead: &[&Candidate]) -> bool {
    dead.iter().any(|o| {
        !std::ptr::eq(*o, c)
            && o.change.path == c.change.path
            && o.symbol.start_line <= c.symbol.start_line
            && c.symbol.end_line <= o.symbol.end_line
            && (o.symbol.start_line, o.symbol.end_line) != (c.symbol.start_line, c.symbol.end_line)
    })
}

fn report(c: &Candidate, in_tests: usize, sev: crate::finding::Severity) -> Option<Finding> {
    let q = c.symbol.qualified();
    let kind = c.symbol.kind.as_str();
    let message = if in_tests > 0 {
        format!(
            "`{q}` ({kind}) mới thêm chỉ được dùng trong test ({in_tests} dòng), code chạy thật không gọi tới."
        )
    } else {
        format!(
            "`{q}` ({kind}) mới thêm nhưng không chỗ nào trong repo dùng (tìm theo AST, view / template / cấu hình tìm theo chữ)."
        )
    };
    let site = Site {
        path: c.change.path,
        text: c.change.new,
        line: c.symbol.line,
    };
    finding(
        site,
        ID,
        sev,
        &q,
        message,
        "Xoá nếu không cần, hoặc nối vào chỗ gọi thật. Nếu được gọi động (send / getattr / tên ghép chuỗi) hay framework tự gọi theo quy ước, giải thích cho người dùng (họ có thể thêm file vào `deadcode.entrypoints` hoặc tên vào `deadcode.entry_names`).",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doi_ten_class_sang_snake() {
        assert_eq!(snake("UserProfile"), "user_profile");
        assert_eq!(snake("A"), "a");
        let re = word_re(&["valid?".into(), "user_profile".into()]).unwrap();
        assert!(re.is_match("x.valid? && y"));
        assert!(!re.is_match("x.valid_now"));
        assert!(re.is_match("has_many :user_profile"));
    }

    #[test]
    fn lop_cha_trong_dong_khai_bao() {
        assert_eq!(
            superclass_of("class CustomCookieAdapter < Split::Persistence::CookieAdapter"),
            Some("CookieAdapter".into())
        );
        assert_eq!(
            superclass_of("export class A extends React.Component {"),
            Some("Component".into())
        );
        assert_eq!(superclass_of("class V(View):"), Some("View".into()));
        assert_eq!(superclass_of("class V(object):"), None);
        assert_eq!(superclass_of("class A"), None);
    }

    #[test]
    fn dau_hieu_ten_ghep_dong() {
        let m = dynamic_markers("register_enechange", None);
        assert!(m.contains(&"register_#{".to_string()));
        assert!(m.contains(&"}_enechange".to_string()));
        assert!(dynamic_markers("go", None).is_empty());
        assert!(
            dynamic_markers("HasImage", Some("SearchCondition"))
                .contains(&"SearchCondition::#{".to_string())
        );
    }
}
