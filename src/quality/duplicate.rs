//! Code mới chép lại một khối đã có trong repo (clone kiểu 1 và 2: bỏ khoảng trắng / comment, mọi
//! tên biến / hàm thành một token, mọi chuỗi / số thành một token).
//!
//! - Tách token bằng bộ đọc đơn giản theo ký hiệu comment của ngôn ngữ (không cần grammar), nên chạy
//!   cả với ngôn ngữ chưa có module.
//! - Chỉ lấy cửa sổ `min_tokens` token nằm trọn trên dòng mới của thay đổi, băm (rolling hash), rồi
//!   quét các file cùng ngôn ngữ trong repo tìm cửa sổ trùng băm; trùng băm thì so lại token để loại
//!   va chạm. Không có index lưu sẵn: mỗi lần chỉ giữ băm của phần code mới (ít), còn file repo
//!   đọc và băm một lượt (đo ở DESIGN.md).
//! - Khối mà mỗi dòng cùng một dạng (danh sách `has_many`, bảng hằng, `import`) không bị báo: trùng
//!   dạng là bình thường, không phải chép logic.

use super::{Changed, Ctx, Site, finding, is_test_path, repo_texts};
use crate::finding::Finding;
use crate::lang::{self, Language};
use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub const ID: &str = "quality.duplicate";

/// Token đã chuẩn hoá: băm của chữ (từ khoá, dấu) hoặc của lớp (tên, chuỗi, số), kèm dòng (từ 1).
#[derive(Default)]
pub struct Tokens {
    pub hashes: Vec<u64>,
    pub lines: Vec<u32>,
}

const IDENT: u64 = 1;
const NUMBER: u64 = 2;
const STRING: u64 = 3;

fn fnv(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    // Không trùng các mã lớp ở trên.
    h | 0x10
}

/// Từ khoá của các ngôn ngữ thường gặp: giữ nguyên chữ (không gộp thành "tên") để cấu trúc
/// (`if` / `return` / `end`) vẫn phân biệt.
const KEYWORDS: &[&str] = &[
    "if",
    "else",
    "elsif",
    "elif",
    "unless",
    "until",
    "while",
    "for",
    "foreach",
    "in",
    "do",
    "end",
    "case",
    "when",
    "then",
    "switch",
    "default",
    "break",
    "continue",
    "return",
    "yield",
    "def",
    "class",
    "module",
    "function",
    "fn",
    "func",
    "lambda",
    "begin",
    "rescue",
    "ensure",
    "raise",
    "try",
    "catch",
    "except",
    "finally",
    "throw",
    "new",
    "this",
    "self",
    "super",
    "nil",
    "null",
    "None",
    "true",
    "false",
    "True",
    "False",
    "and",
    "or",
    "not",
    "is",
    "const",
    "let",
    "var",
    "static",
    "public",
    "private",
    "protected",
    "import",
    "from",
    "export",
    "package",
    "use",
    "struct",
    "interface",
    "type",
    "impl",
    "pub",
    "mut",
    "match",
    "loop",
    "async",
    "await",
    "go",
    "defer",
    "select",
    "with",
    "as",
    "pass",
    "echo",
    "typeof",
    "instanceof",
    "void",
    "delete",
    "extends",
    "implements",
];

fn keywords() -> &'static HashSet<&'static str> {
    static K: OnceLock<HashSet<&'static str>> = OnceLock::new();
    K.get_or_init(|| KEYWORDS.iter().copied().collect())
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$' || b == b'@' || b >= 0x80
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// Bộ tách token: vị trí đang đọc, dòng hiện tại và kết quả.
struct Lexer<'a> {
    text: &'a str,
    b: &'a [u8],
    lang: &'a Language,
    i: usize,
    line: u32,
    out: Tokens,
}

impl Lexer<'_> {
    fn push(&mut self, h: u64, line: u32) {
        self.out.hashes.push(h);
        self.out.lines.push(line);
    }

    /// Bỏ qua comment ở vị trí hiện tại; `false` = không phải comment.
    fn comment(&mut self) -> bool {
        let rest = &self.b[self.i..];
        if self
            .lang
            .line_comments
            .iter()
            .any(|p| rest.starts_with(p.as_bytes()))
        {
            while self.i < self.b.len() && self.b[self.i] != b'\n' {
                self.i += 1;
            }
            return true;
        }
        // Họ C (comment `//`) có thêm comment khối `/* */`.
        if !(self.lang.line_comments.contains(&"//") && rest.starts_with(b"/*")) {
            return false;
        }
        self.i += 2;
        while self.i < self.b.len() && !self.b[self.i..].starts_with(b"*/") {
            self.line += u32::from(self.b[self.i] == b'\n');
            self.i += 1;
        }
        self.i = (self.i + 2).min(self.b.len());
        true
    }

    /// Chuỗi `'...'`, `"..."`, `` `...` ``, `"""..."""`: một token, tính ở dòng mở.
    fn string(&mut self, quote: u8) {
        let start_line = self.line;
        let rest = &self.b[self.i..];
        let triple = rest.len() >= 3 && rest[1] == quote && rest[2] == quote;
        let close: &[u8] = if triple { &rest[..3] } else { &rest[..1] };
        let multi = triple || quote == b'`';
        self.i += close.len();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            if c == b'\\' {
                self.i += 2;
                continue;
            }
            if self.b[self.i..].starts_with(close) {
                self.i += close.len();
                break;
            }
            // Chuỗi một dòng chưa đóng (ký tự `'` của Rust lifetime...): dừng ở cuối dòng.
            if c == b'\n' && !multi {
                break;
            }
            self.line += u32::from(c == b'\n');
            self.i += 1;
        }
        self.push(STRING, start_line);
    }

    fn word(&mut self) {
        let s = self.i;
        self.i += 1;
        while self.i < self.b.len() && is_ident(self.b[self.i]) {
            self.i += 1;
        }
        // Ruby: `valid?`, `save!` (không nhầm với `!=`).
        if self.i < self.b.len()
            && matches!(self.b[self.i], b'?' | b'!')
            && self.b.get(self.i + 1) != Some(&b'=')
        {
            self.i += 1;
        }
        let word = &self.text[s..self.i];
        let h = if keywords().contains(word) {
            fnv(word.as_bytes())
        } else {
            IDENT
        };
        self.push(h, self.line);
    }

    fn number(&mut self) {
        while self.i < self.b.len()
            && (self.b[self.i].is_ascii_alphanumeric() || matches!(self.b[self.i], b'_' | b'.'))
        {
            self.i += 1;
        }
        self.push(NUMBER, self.line);
    }

    fn run(mut self) -> Tokens {
        while self.i < self.b.len() {
            let c = self.b[self.i];
            if c.is_ascii_whitespace() {
                self.line += u32::from(c == b'\n');
                self.i += 1;
            } else if self.comment() {
            } else if matches!(c, b'"' | b'\'' | b'`') {
                self.string(c);
            } else if c.is_ascii_digit() {
                self.number();
            } else if is_ident_start(c) {
                self.word();
            } else {
                self.push(fnv(&self.b[self.i..self.i + 1]), self.line);
                self.i += 1;
            }
        }
        self.out
    }
}

/// Tách token theo ký hiệu comment của ngôn ngữ.
pub fn lex(text: &str, lang: &Language) -> Tokens {
    Lexer {
        text,
        b: text.as_bytes(),
        lang,
        i: 0,
        line: 1,
        out: Tokens::default(),
    }
    .run()
}

const BASE: u64 = 0x0000_0100_0000_01b3;

/// Băm của mọi cửa sổ `k` token liên tiếp (vị trí đầu cửa sổ = chỉ số).
fn windows(h: &[u64], k: usize) -> Vec<u64> {
    if h.len() < k || k == 0 {
        return Vec::new();
    }
    let top = (1..k).fold(1u64, |p, _| p.wrapping_mul(BASE));
    let mut cur = h[..k]
        .iter()
        .fold(0u64, |a, &x| a.wrapping_mul(BASE).wrapping_add(x));
    let mut out = Vec::with_capacity(h.len() - k + 1);
    out.push(cur);
    for i in k..h.len() {
        cur = cur
            .wrapping_sub(h[i - k].wrapping_mul(top))
            .wrapping_mul(BASE)
            .wrapping_add(h[i]);
        out.push(cur);
    }
    out
}

/// File được xét trùng lặp: code, không phải cấu hình / tài liệu / template HTML / stylesheet
/// (CSS lặp khối giữa bản PC / SP là cách viết phổ biến, không phải logic bị chép).
pub fn applies(rel: &str, lang: &Language) -> bool {
    let ext = rel
        .rsplit('/')
        .next()
        .and_then(|n| n.rsplit_once('.'))
        .map_or("", |(_, e)| e);
    !matches!(lang.id, "config" | "text" | "erb" | "sql")
        && !matches!(ext, "css" | "scss" | "sass" | "less" | "styl" | "svg")
}

/// Một khối trùng: vị trí token [qs, qe) trong file mới, [ts, te) trong file đích.
struct Region {
    target: usize,
    qs: usize,
    qe: usize,
    ts: usize,
    te: usize,
}

/// Một file mới / đã sửa cần tìm khối trùng.
struct Query<'a> {
    change: &'a Changed<'a>,
    lang: &'static Language,
    tokens: Tokens,
    /// Token nằm trên dòng mới.
    fresh: Vec<bool>,
}

/// Cửa sổ trùng: (query, vị trí trong query, vị trí trong file đích).
type Hit = (usize, usize, usize);

/// Trạng thái một lần tìm: các query và băm của những cửa sổ nằm trọn trên dòng mới.
struct Search<'a> {
    k: usize,
    queries: Vec<Query<'a>>,
    wanted: HashMap<u64, Vec<(usize, usize)>>,
    by_path: HashMap<&'a str, usize>,
}

impl<'a> Search<'a> {
    fn new(queries: Vec<Query<'a>>, k: usize) -> Self {
        let mut wanted: HashMap<u64, Vec<(usize, usize)>> = HashMap::new();
        for (qi, q) in queries.iter().enumerate() {
            // Số token cũ tính tới vị trí i: cửa sổ [p, p+k) mới trọn khi hai đầu bằng nhau.
            let mut old = vec![0usize; q.fresh.len() + 1];
            for (i, a) in q.fresh.iter().enumerate() {
                old[i + 1] = old[i] + usize::from(!a);
            }
            for (pos, h) in windows(&q.tokens.hashes, k).into_iter().enumerate() {
                if old[pos + k] == old[pos] {
                    wanted.entry(h).or_default().push((qi, pos));
                }
            }
        }
        let by_path = queries
            .iter()
            .enumerate()
            .map(|(i, q)| (q.change.path, i))
            .collect();
        Self {
            k,
            queries,
            wanted,
            by_path,
        }
    }

    /// Cửa sổ của file `rel` trùng cửa sổ mới (đã so lại token để loại va chạm băm).
    fn scan(&self, rel: &str, tokens: &Tokens) -> Vec<Hit> {
        let k = self.k;
        let me = self.by_path.get(rel).copied();
        let mut hits = Vec::new();
        for (tpos, h) in windows(&tokens.hashes, k).into_iter().enumerate() {
            let Some(list) = self.wanted.get(&h) else {
                continue;
            };
            for &(qi, qpos) in list {
                let q = &self.queries[qi];
                let same = q.tokens.hashes[qpos..qpos + k] == tokens.hashes[tpos..tpos + k];
                if same && !self.own(me, qi, qpos, rel, tpos) {
                    hits.push((qi, qpos, tpos));
                }
            }
        }
        hits
    }

    /// Chỗ trùng không tính: chính cửa sổ đó, hoặc hai chỗ đều là code mới mà chỗ đích nằm sau
    /// (chỉ báo chỗ sau, trỏ về chỗ trước).
    fn own(&self, me: Option<usize>, qi: usize, qpos: usize, rel: &str, tpos: usize) -> bool {
        let Some(si) = me else {
            return false;
        };
        if si == qi && qpos.abs_diff(tpos) < self.k {
            return true;
        }
        let t_new = self.queries[si].fresh[tpos..tpos + self.k]
            .iter()
            .all(|a| *a);
        t_new && (self.queries[qi].change.path, qpos) <= (rel, tpos)
    }

    /// Gộp cửa sổ liền nhau cùng đường chéo thành khối.
    fn regions(&self, target: usize, mut hits: Vec<Hit>, out: &mut [Vec<Region>]) {
        hits.sort_by_key(|&(qi, qpos, tpos)| (qi, qpos as i64 - tpos as i64, qpos));
        let mut i = 0;
        while i < hits.len() {
            let (qi, qs, ts) = hits[i];
            let mut j = i;
            while j + 1 < hits.len()
                && hits[j + 1].0 == qi
                && hits[j + 1].1 == hits[j].1 + 1
                && hits[j + 1].2 == hits[j].2 + 1
            {
                j += 1;
            }
            out[qi].push(Region {
                target,
                qs,
                qe: hits[j].1 + self.k,
                ts,
                te: hits[j].2 + self.k,
            });
            i = j + 1;
        }
    }
}

/// Ngưỡng và mức của lần kiểm.
struct Limits {
    min_lines: usize,
    max_matches: usize,
    severity: crate::finding::Severity,
}

pub fn check(ctx: &Ctx, changes: &[Changed]) -> Result<Vec<Finding>> {
    let cfg = &ctx.engine.cfg.duplicate;
    let Some(severity) = ctx.level(ID, cfg.severity) else {
        return Ok(Vec::new());
    };
    let exclude = super::globs(&cfg.exclude, "duplicate.exclude")?;
    let skip = |rel: &str, lang: &Language| {
        !applies(rel, lang)
            || is_test_path(rel)
            || ctx.engine.is_ignored(rel)
            || exclude.is_match(rel)
    };
    let mut queries = Vec::new();
    for c in changes {
        let Some(lang) = lang::detect(c.path).filter(|l| !skip(c.path, l)) else {
            continue;
        };
        let tokens = lex(c.new, lang);
        // Dòng mới, trừ khối test ngay trong file (Rust `#[cfg(test)] mod`).
        let tests = super::inline_tests(c.path, c.new)?;
        let fresh = tokens
            .lines
            .iter()
            .map(|&l| c.is_added(l as usize) && !super::within(&tests, l as usize))
            .collect();
        queries.push(Query {
            change: c,
            lang,
            tokens,
            fresh,
        });
    }
    let search = Search::new(queries, cfg.min_tokens.max(10));
    if search.wanted.is_empty() {
        return Ok(Vec::new());
    }
    let langs: HashSet<&str> = search.queries.iter().map(|q| q.lang.id).collect();
    // Quét file cùng ngôn ngữ (file đã đổi dùng nội dung mới).
    let scanned = repo_texts(
        ctx,
        |rel| lang::detect(rel).is_some_and(|l| langs.contains(l.id) && !skip(rel, l)),
        |rel, text| -> Result<Option<(Tokens, Vec<Hit>)>> {
            let lang = lang::detect(rel).expect("đã lọc theo ngôn ngữ");
            let tokens = lex(text, lang);
            let tests = super::inline_tests(rel, text)?;
            let mut hits = search.scan(rel, &tokens);
            hits.retain(|&(_, _, tpos)| !super::within(&tests, tokens.lines[tpos] as usize));
            Ok((!hits.is_empty()).then_some((tokens, hits)))
        },
    )?;
    let mut targets: Vec<(String, Tokens)> = Vec::new();
    let mut regions: Vec<Vec<Region>> = search.queries.iter().map(|_| Vec::new()).collect();
    for (rel, (tokens, hits)) in scanned {
        search.regions(targets.len(), hits, &mut regions);
        targets.push((rel, tokens));
    }
    let limits = Limits {
        min_lines: cfg.min_lines.max(2),
        max_matches: cfg.max_matches,
        severity,
    };
    let mut out = Vec::new();
    for (q, rs) in search.queries.iter().zip(regions) {
        out.extend(report(q, rs, &targets, &limits));
    }
    Ok(out)
}

/// Vi phạm cho các khối trùng của một file: khối dài nhất trước, khối chồng lên khối đã báo thì bỏ.
fn report(
    q: &Query,
    mut rs: Vec<Region>,
    targets: &[(String, Tokens)],
    l: &Limits,
) -> Vec<Finding> {
    rs.sort_by_key(|r| (std::cmp::Reverse(r.qe - r.qs), r.target, r.ts));
    let mut taken: Vec<(usize, usize)> = Vec::new();
    let mut out = Vec::new();
    for r in &rs {
        if taken.iter().any(|&(s, e)| r.qs < e && s < r.qe) {
            continue;
        }
        let qlines = &q.tokens.lines[r.qs..r.qe];
        let distinct: HashSet<u32> = qlines.iter().copied().collect();
        if distinct.len() < l.min_lines || repetitive(&q.tokens, r.qs, r.qe) {
            continue;
        }
        let (first, last) = (qlines[0] as usize, qlines[qlines.len() - 1] as usize);
        let (tpath, ttok) = &targets[r.target];
        let (tfirst, tlast) = (ttok.lines[r.ts] as usize, ttok.lines[r.te - 1] as usize);
        // Cùng file mà hai khối chạm / chồng nhau: một dãy dòng na ná nhau liền mạch (gán lần lượt
        // từng trường...), không phải chép một khối sang chỗ khác.
        if *tpath == q.change.path && tfirst <= last + 1 && first <= tlast + 1 {
            continue;
        }
        taken.push((r.qs, r.qe));
        // Chỗ trùng khác phủ cùng khối; nhiều quá là khuôn mẫu chung của dự án, không báo.
        let others: HashSet<(usize, usize)> = rs
            .iter()
            .filter(|o| o.qs < r.qe && r.qs < o.qe && (o.target, o.ts) != (r.target, r.ts))
            .map(|o| (o.target, o.ts))
            .collect();
        if others.len() > l.max_matches {
            continue;
        }
        let more = if others.is_empty() {
            String::new()
        } else {
            format!(" và {} chỗ khác", others.len())
        };
        let message = format!(
            "Khối dòng {first}-{last} ({} dòng, {} token) trùng với `{tpath}:{}-{}`{more} (so theo token: đổi tên biến / giá trị vẫn tính là trùng).",
            distinct.len(),
            r.qe - r.qs,
            tfirst,
            tlast,
        );
        // Vân tay: dòng đầu khối + file bị trùng (không theo số dòng / độ dài khối).
        let head = q.change.new.lines().nth(first - 1).unwrap_or("");
        let site = Site {
            path: q.change.path,
            text: q.change.new,
            line: first,
        };
        out.extend(finding(
            site,
            ID,
            l.severity,
            &format!("{tpath}|{head}"),
            message,
            "Dùng lại code có sẵn: gọi hàm đã có, hoặc tách phần chung thành một hàm / module rồi gọi ở cả hai nơi thay vì chép.",
        ));
    }
    out
}

/// Khối mà các dòng chỉ có ít dạng khác nhau (khai báo lặp lại một mẫu) thì không tính là chép
/// logic: số dạng dòng (chuỗi token đã chuẩn hoá của dòng) phải từ một nửa số dòng trở lên.
fn repetitive(t: &Tokens, s: usize, e: usize) -> bool {
    let mut shapes: HashMap<u32, u64> = HashMap::new();
    for i in s..e {
        let h = shapes.entry(t.lines[i]).or_insert(0);
        *h = h.wrapping_mul(BASE).wrapping_add(t.hashes[i]);
    }
    let distinct: HashSet<u64> = shapes.values().copied().collect();
    distinct.len() * 2 < shapes.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ruby() -> &'static Language {
        lang::detect("a.rb").unwrap()
    }

    #[test]
    fn khoi_lap_hai_dang_xen_ke_la_khai_bao() {
        // Gán lần lượt từng trường, xen kẽ hai dạng (một dòng / xuống dòng): vẫn là khai báo lặp.
        let mut src = String::new();
        for i in 0..12 {
            src.push_str(&format!("v{i} = load(@e, :f{i}, v{i}, add: true)\n"));
            src.push_str(&format!("w{i} =\n  load(@e, :g{i}, w{i}, add: true)\n"));
        }
        let t = lex(&src, ruby());
        assert!(repetitive(&t, 0, t.hashes.len()));
    }

    #[test]
    fn tach_token_bo_comment_va_chuan_hoa_ten() {
        let a = lex("x = foo(1, 'a') # comment\n", ruby());
        let b = lex("total = bar(22, \"zz\")\n", ruby());
        assert_eq!(a.hashes, b.hashes);
        assert_eq!(a.lines, vec![1; 8]);
        // Từ khoá giữ nguyên: `if` khác `while`.
        assert_ne!(
            lex("if x\nend", ruby()).hashes,
            lex("while x\nend", ruby()).hashes
        );
        let js = lang::detect("a.js").unwrap();
        let c = lex("/* a\nb */ x = `m\nn`; // c\ny", js);
        assert_eq!(c.lines, vec![2, 2, 2, 3, 4]);
    }

    #[test]
    fn bam_cua_so_lan_dan_dung() {
        let h: Vec<u64> = (1..20).collect();
        let w = windows(&h, 5);
        assert_eq!(w.len(), 15);
        assert_eq!(w[3], windows(&h[3..8], 5)[0]);
    }

    #[test]
    fn khoi_lap_mot_mau_la_khai_bao() {
        let src = "has_many :a\nhas_many :b\nhas_many :c\nhas_many :d\n";
        let t = lex(src, ruby());
        assert!(repetitive(&t, 0, t.hashes.len()));
        let t = lex("x = 1\nif y\n  z(x)\nend\n", ruby());
        assert!(!repetitive(&t, 0, t.hashes.len()));
    }
}
