//! `aiguard_context`: mọi thứ AI cần biết trước khi tạo / sửa một file, gọn trong một lần gọi:
//! ngôn ngữ + version của workspace, luật áp cho đường dẫn, câu hỏi review sẽ bị hỏi, file mẫu chuẩn
//! (`golden_examples`), file cùng vai trò bên cạnh (kèm mục lục ngắn), quy ước đặt tên suy ra từ các
//! file đó (kiểu tên file, hậu tố class, chỗ đặt test), và symbol có sẵn liên quan tới tên file.
//!
//! Quy ước chỉ suy ra khi đa số file bên cạnh cùng theo (từ 60%), để không đưa quy ước sai cho AI.

use crate::engine::Engine;
use crate::reuse::{self, Query, Registry, ReuseConfig, role_of, tokens};
use crate::{lang, mcp};
use anyhow::Result;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// Rút gọn danh sách luật khi dài hơn mức này (ký tự): giữ luật riêng của vùng, còn lại chỉ đếm.
const RULES_BUDGET: usize = 900;

/// Kiểu đặt tên của một tên file (không đuôi). `None` = một từ thường, hợp mọi kiểu.
fn case_of(stem: &str) -> Option<&'static str> {
    if stem.contains('-') {
        Some("kebab-case")
    } else if stem.contains('_') {
        Some("snake_case")
    } else if stem.starts_with(|c: char| c.is_ascii_uppercase()) {
        Some("PascalCase")
    } else if stem.chars().any(|c| c.is_ascii_uppercase()) {
        Some("camelCase")
    } else {
        None
    }
}

fn stem_of(rel: &str) -> &str {
    let file = rel.rsplit('/').next().unwrap_or(rel);
    file.split('.').next().unwrap_or(file)
}

fn ext_of(rel: &str) -> &str {
    let file = rel.rsplit('/').next().unwrap_or(rel);
    file.split_once('.').map_or("", |(_, e)| e)
}

fn dir_of(rel: &str) -> &str {
    rel.rsplit_once('/').map_or("", |(d, _)| d)
}

/// `users_controller` -> `UsersController`.
fn pascal(stem: &str) -> String {
    tokens(stem)
        .iter()
        .map(|t| {
            let mut c = t.chars();
            c.next()
                .map(|f| f.to_uppercase().chain(c).collect::<String>())
                .unwrap_or_default()
        })
        .collect()
}

/// Từ cuối viết hoa của tên kiểu: `UsersController` -> `Controller`.
fn type_suffix(name: &str) -> Option<&str> {
    let name = name.rsplit([':', '.']).next().unwrap_or(name);
    let i = name.rfind(|c: char| c.is_ascii_uppercase())?;
    (i > 0).then(|| &name[i..])
}

/// Tên gốc của file test: bỏ hậu tố / tiền tố test (`users_controller_spec` -> `users_controller`).
fn test_base(stem: &str) -> &str {
    for suf in ["_spec", "_test", "Tests", "Test", ".spec", ".test"] {
        if let Some(b) = stem.strip_suffix(suf).filter(|b| !b.is_empty()) {
            return b;
        }
    }
    stem.strip_prefix("test_").unwrap_or(stem)
}

/// Tên file test có cả phần `.spec` / `.test` trong đuôi (`a.spec.ts`): tách lấy tên gốc.
fn test_key(rel: &str) -> String {
    let file = rel.rsplit('/').next().unwrap_or(rel);
    let mut parts: Vec<&str> = file.split('.').collect();
    parts.pop(); // đuôi
    let stem = parts.join(".");
    test_base(&stem).to_string()
}

/// Số đoạn thư mục chung (tính từ cuối) của hai đường dẫn: test cùng nhánh thư mục xếp trước.
fn shared_tail(a: &str, b: &str) -> usize {
    a.rsplit('/')
        .zip(b.rsplit('/'))
        .take_while(|(x, y)| x == y)
        .count()
}

/// Ngữ cảnh cho file `rel` (tương đối từ gốc repo; có thể chưa tồn tại).
/// Phần của `aiguard_context` cần trả về (mặc định: tất cả). Gọi lại cho cùng file thì chỉ xin
/// phần cần, đỡ tốn token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sections {
    pub rules: bool,
    pub review: bool,
    pub golden: bool,
    pub files: bool,
    pub reuse: bool,
}

impl Sections {
    pub const ALL: Sections = Sections {
        rules: true,
        review: true,
        golden: true,
        files: true,
        reuse: true,
    };
    pub const NAMES: &'static str = "rules, review, golden, files, reuse";

    /// Từ danh sách tên; rỗng = tất cả. Tên lạ là lỗi (không lặng lẽ bỏ qua).
    pub fn parse<S: AsRef<str>>(names: &[S]) -> Result<Sections> {
        if names.is_empty() {
            return Ok(Sections::ALL);
        }
        let mut out = Sections {
            rules: false,
            review: false,
            golden: false,
            files: false,
            reuse: false,
        };
        for n in names {
            match n.as_ref().trim() {
                "all" => return Ok(Sections::ALL),
                "rules" => out.rules = true,
                "review" => out.review = true,
                "golden" => out.golden = true,
                "files" => out.files = true,
                "reuse" => out.reuse = true,
                other => anyhow::bail!(
                    "section `{other}` không có; chọn trong: {}, all",
                    Self::NAMES
                ),
            }
        }
        Ok(out)
    }
}

pub fn context_text(
    engine: &Engine,
    reg: &mut Registry,
    rel: &str,
    want: Sections,
) -> Result<String> {
    let cfg = ReuseConfig::load(engine)?;
    // Kho symbol chỉ cần cho mẫu chuẩn, file bên cạnh và code có sẵn.
    if want.golden || want.files || want.reuse {
        reg.refresh(engine)?;
    }
    let mut out = Vec::new();
    let exists = engine.root.join(rel).is_file();
    let language = lang::detect(rel);
    let role = role_of(rel);
    out.push(format!(
        "# `{rel}` ({}{})",
        if exists { "đã có" } else { "file mới" },
        role.map(|r| format!(", vai trò {r}")).unwrap_or_default()
    ));
    out.extend(engine.cfg_note());

    // Ngôn ngữ, workspace, version.
    let ws = engine.workspace_of(rel);
    let versions: Vec<String> = ws
        .versions
        .iter()
        .map(|(k, v)| format!("{k} {v}"))
        .collect();
    let lang_line = match language {
        Some(l) => match lang::module_of(l.id) {
            Some(m) if ws.modules.contains(&m.id) => format!("{} (module {})", l.id, m.id),
            Some(m) => format!(
                "{} (module {} không bật ở workspace này: chỉ luật chung)",
                l.id, m.id
            ),
            None => format!("{} (chưa có module: luật chung core vẫn chạy)", l.id),
        },
        None => "không quét (nhị phân / lockfile)".into(),
    };
    out.push(format!(
        "Ngôn ngữ: {lang_line}. Workspace {}: {}",
        ws.label(),
        if versions.is_empty() {
            "chưa khai báo version (aiguard init tự tìm)".to_string()
        } else {
            format!("version [{}]", versions.join(", "))
        }
    ));

    if want.rules {
        rules_part(engine, rel, language, &mut out);
    }
    if want.review {
        review_part(engine, rel, &mut out);
    }
    if want.golden {
        golden_part(&cfg, reg, rel, role, &mut out);
    }
    if want.files {
        files_part(engine, reg, rel, role, &mut out)?;
    }
    if want.reuse {
        reuse_part(&cfg, reg, rel, &mut out);
    }
    if (want.golden || want.files || want.reuse)
        && let Some(n) = reg.note()
    {
        out.push(n);
    }
    Ok(out.join("\n"))
}

fn rules_part(
    engine: &Engine,
    rel: &str,
    language: Option<&lang::Language>,
    out: &mut Vec<String>,
) {
    let rules = mcp::applicable_rules(engine, Some(rel), language);
    let lines: Vec<String> = rules.iter().map(|r| mcp::rule_line(r)).collect();
    let total: usize = lines.iter().map(String::len).sum();
    if rules.is_empty() {
        out.push("Luật: không có luật nào áp dụng.".into());
    } else if total <= RULES_BUDGET {
        out.push(format!("Luật ({}):", rules.len()));
        out.extend(lines);
    } else {
        // Dài: luật riêng cho vùng này (có `paths`) in đủ, còn lại liệt kê id lỗi.
        let (specific, general): (Vec<&crate::rule::Rule>, Vec<&crate::rule::Rule>) =
            rules.iter().copied().partition(|r| !r.def.paths.is_empty());
        // Luật chung (`universal.*`: bí mật, SQL nguy hiểm...) chỉ đếm; id lỗi của module ngôn ngữ
        // in ra vì đó là cách viết riêng của ngôn ngữ / version này.
        let errors: Vec<&str> = general
            .iter()
            .filter(|r| r.def.severity == crate::finding::Severity::Error)
            .map(|r| r.def.id.as_str())
            .filter(|id| !id.starts_with("universal."))
            .collect();
        let universal = general
            .iter()
            .filter(|r| r.def.id.starts_with("universal."))
            .count();
        let own = if errors.is_empty() {
            String::new()
        } else {
            format!(
                " Lỗi chặn riêng: {}{}.",
                errors
                    .iter()
                    .take(12)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", "),
                if errors.len() > 12 { ", …" } else { "" }
            )
        };
        out.push(format!(
            "Luật: {} luật, chi tiết + cách viết đúng: aiguard_rules với path này.{own} Cộng {universal} luật chung (bí mật, SQL, tắt lint / test...).",
            rules.len(),
        ));
        out.extend(specific.iter().take(6).map(|r| mcp::rule_line(r)));
    }
}

/// Checkpoint review sẽ hỏi khi file này đổi.
fn review_part(engine: &Engine, rel: &str, out: &mut Vec<String>) {
    let (always, on_pattern): (Vec<_>, Vec<_>) = engine
        .checkpoints
        .iter()
        .filter(|c| c.def.stop && c.covers(rel))
        .partition(|c| !c.needs_text());
    if !always.is_empty() || !on_pattern.is_empty() {
        out.push("Review sẽ hỏi (trả lời trước khi báo xong):".into());
        out.extend(
            always
                .iter()
                .map(|c| format!("- [{}] {}", c.def.lens, c.def.title)),
        );
        if !on_pattern.is_empty() {
            let titles: Vec<&str> = on_pattern.iter().map(|c| c.def.title.as_str()).collect();
            out.push(format!("- khi thêm code tương ứng: {}", titles.join("; ")));
        }
    }
}

fn golden_part(
    cfg: &ReuseConfig,
    reg: &Registry,
    rel: &str,
    role: Option<&str>,
    out: &mut Vec<String>,
) {
    let golden: Vec<&(String, String, String)> = cfg
        .golden
        .iter()
        .filter(|(w, _, _)| w.is_empty() || rel.starts_with(&format!("{w}/")))
        .collect();
    let matching: Vec<&&(String, String, String)> = golden
        .iter()
        .filter(|(_, k, p)| role.is_some_and(|r| k == r || role_of(p) == Some(r)))
        .collect();
    // Workspace sâu hơn đè gốc khi trùng vai trò.
    if let Some((_, k, p)) = matching.iter().max_by_key(|(w, _, _)| w.len()) {
        out.push(format!("Mẫu chuẩn (golden_examples.{k}): {p}"));
        out.extend(outline(reg, p, 6));
    } else if !golden.is_empty() {
        let list: Vec<String> = golden
            .iter()
            .take(4)
            .map(|(_, k, p)| format!("{k}: {p}"))
            .collect();
        out.push(format!("Mẫu chuẩn (vai trò khác): {}", list.join(", ")));
    }
}

/// File bên cạnh cùng đuôi (không có thì file cùng vai trò ở nơi khác) và quy ước suy ra từ chúng.
fn files_part(
    engine: &Engine,
    reg: &Registry,
    rel: &str,
    role: Option<&str>,
    out: &mut Vec<String>,
) -> Result<()> {
    let ext = ext_of(rel);
    let dir = dir_of(rel);
    let stem = stem_of(rel);
    let pool: Vec<String> = if reuse::indexable(rel) {
        reg.files().cloned().collect()
    } else {
        // File không trích symbol được (template...): cần danh sách đầy đủ của repo.
        engine.all_files()?
    };
    let suffix = tokens(stem).last().cloned();
    let same_suffix = |f: &str| tokens(stem_of(f)).last() == suffix.as_ref();
    let mut sibs: Vec<&String> = pool
        .iter()
        .filter(|f| f.as_str() != rel && dir_of(f) == dir && ext_of(f) == ext)
        .filter(|f| !reuse::is_test_path(f) || reuse::is_test_path(rel))
        .collect();
    let mut where_ = "cùng thư mục";
    if sibs.is_empty()
        && let Some(r) = role
    {
        sibs = pool
            .iter()
            .filter(|f| f.as_str() != rel && ext_of(f) == ext && role_of(f) == Some(r))
            .collect();
        where_ = "cùng vai trò";
    }
    let mtime = |f: &str| {
        std::fs::metadata(engine.root.join(f))
            .and_then(|m| m.modified())
            .ok()
    };
    // Cùng hậu tố tên (`*_controller`) trước, rồi file sửa gần đây (phong cách mới nhất).
    let mut keyed: Vec<(bool, Option<std::time::SystemTime>, &String)> = sibs
        .iter()
        .map(|f| (same_suffix(f), mtime(f), *f))
        .collect();
    keyed.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(a.2.cmp(b.2)));
    let sibs: Vec<&String> = keyed.into_iter().map(|(_, _, f)| f).collect();
    if !sibs.is_empty() {
        let names: Vec<&str> = sibs
            .iter()
            .take(5)
            .map(|f| {
                if where_ == "cùng thư mục" {
                    f.rsplit('/').next().unwrap_or(f)
                } else {
                    f.as_str()
                }
            })
            .collect();
        out.push(format!(
            "File {where_} ({}): {}{}",
            sibs.len(),
            names.join(", "),
            if sibs.len() > 5 { ", …" } else { "" }
        ));
        for f in sibs.iter().take(2) {
            let o = outline(reg, f, 4);
            if !o.is_empty() {
                out.push(format!("  {f}:"));
                out.extend(o);
            }
        }
        out.extend(conventions(reg, &engine.root, rel, &sibs, &pool));
    }
    Ok(())
}

/// Symbol có sẵn liên quan tới tên file.
fn reuse_part(cfg: &ReuseConfig, reg: &Registry, rel: &str, out: &mut Vec<String>) {
    let stem = stem_of(rel);
    const GENERIC: &[&str] = &[
        "controller",
        "service",
        "helper",
        "spec",
        "test",
        "tests",
        "component",
        "index",
        "model",
        "view",
        "page",
        "store",
        "use",
        "api",
        "util",
        "utils",
        "job",
        "mailer",
        "repository",
        "module",
        "types",
        "type",
        "main",
        "base",
        "new",
    ];
    let words: Vec<String> = tokens(stem)
        .into_iter()
        .filter(|t| t.len() > 2 && !GENERIC.contains(&t.as_str()))
        .collect();
    if !words.is_empty() {
        let q = words.join(" ");
        let hits = reuse::search(
            reg,
            cfg,
            &Query {
                text: &q,
                kind: None,
                scope: None,
                limit: 5,
                exclude: Some(rel),
                strong: true,
            },
        );
        if !hits.is_empty() {
            out.push(format!(
                "Có sẵn liên quan `{q}` (dùng lại trước khi viết mới; tìm thêm: aiguard_find_reuse):"
            ));
            out.extend(hits.iter().map(|h| {
                // Một dòng mỗi kết quả, cắt ngắn cho gọn.
                let line = reuse::hit_line(h);
                let first = line.lines().next().unwrap_or("");
                let mut t: String = first.chars().take(150).collect();
                if first.chars().count() > 150 {
                    t.push('…');
                }
                t
            }));
        }
    }
}

/// Mục lục ngắn của một file trong kho: tối đa `n` dòng `  dòng: khai báo`.
fn outline(reg: &Registry, rel: &str, n: usize) -> Vec<String> {
    let Some(syms) = reg.symbols_of(rel) else {
        return Vec::new();
    };
    // SFC: biến trong `<script>` (`const router = useRouter()`) không cho thấy cấu trúc.
    let sfc = rel.ends_with(".vue") || rel.ends_with(".svelte");
    let syms: Vec<&reuse::Entry> = syms
        .iter()
        .filter(|e| {
            !sfc || matches!(
                e.kind.as_str(),
                "component" | "function" | "composable" | "class"
            )
        })
        .collect();
    let mut out: Vec<String> = syms
        .iter()
        .take(n)
        .map(|e| {
            let sig: String = e.sig.chars().take(80).collect();
            format!("    {}: {sig}", e.line)
        })
        .collect();
    if syms.len() > n {
        out.push(format!("    … {} khai báo khác", syms.len() - n));
    }
    out
}

/// Quy ước suy ra từ các file bên cạnh: kiểu tên file, hậu tố / tên class, chỗ đặt test.
fn conventions(
    reg: &Registry,
    root: &Path,
    rel: &str,
    sibs: &[&String],
    pool: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    let stem = stem_of(rel);
    let majority = |count: usize, total: usize| total >= 2 && count * 10 >= total * 6;

    // Kiểu tên file.
    let mut cases: BTreeMap<&str, usize> = BTreeMap::new();
    for f in sibs {
        if let Some(c) = case_of(stem_of(f)) {
            *cases.entry(c).or_default() += 1;
        }
    }
    let typed: usize = cases.values().sum();
    if let Some((case, n)) = cases.iter().max_by_key(|(_, n)| **n)
        && majority(*n, typed)
    {
        let mut line = format!("Quy ước: tên file {case} ({n}/{typed})");
        if let Some(mine) = case_of(stem)
            && mine != *case
        {
            line += &format!(" — `{stem}` đang là {mine}, đổi cho khớp");
        }
        out.push(line);
    }

    // Tên kiểu chính của file: hậu tố chung, có trùng tên file không.
    let mut suffixes: HashMap<&str, usize> = HashMap::new();
    let mut same_as_file = 0;
    let mut with_type = 0;
    for f in sibs {
        let Some(t) = reg.symbols_of(f).and_then(|s| {
            s.iter().find(|e| {
                e.qualified.is_none()
                    && matches!(
                        e.kind.as_str(),
                        "class" | "module" | "struct" | "interface" | "component" | "trait"
                    )
            })
        }) else {
            continue;
        };
        with_type += 1;
        if let Some(s) = type_suffix(&t.name) {
            *suffixes.entry(s).or_default() += 1;
        }
        // `class Admin::UsersController` / `Foo.Bar`: so đoạn cuối của tên.
        let last = t.name.rsplit([':', '.']).next().unwrap_or(&t.name);
        if last == pascal(stem_of(f)) || last == stem_of(f) {
            same_as_file += 1;
        }
    }
    if let Some((suffix, n)) = suffixes.iter().max_by_key(|(_, n)| **n)
        && majority(*n, with_type)
    {
        out.push(format!("Quy ước: tên class *{suffix} ({n}/{with_type})"));
    }
    if majority(same_as_file, with_type) {
        out.push(format!(
            "Quy ước: class chính trùng tên file ({same_as_file}/{with_type}) → file này: `{}`",
            pascal(stem)
        ));
    }

    // Chỗ đặt test: tìm test của file bên cạnh, suy ra đường dẫn test cho file này.
    let mut tests: HashMap<String, Vec<&String>> = HashMap::new();
    for f in pool.iter().filter(|f| reuse::is_test_path(f)) {
        tests.entry(test_key(f)).or_default().push(f);
    }
    let pick = |src: &str| -> Option<&String> {
        tests
            .get(stem_of(src))?
            .iter()
            .max_by_key(|t| shared_tail(dir_of(t), dir_of(src)))
            .copied()
    };
    if let Some(own) = pick(rel) {
        out.push(format!("Test hiện có của file này: {own}"));
    } else if let Some((sib, t)) = sibs.iter().find_map(|s| pick(s).map(|t| (*s, t))) {
        let sib_stem = stem_of(sib);
        let file = t.rsplit('/').next().unwrap_or(t);
        let want = format!(
            "{}{}",
            t.strip_suffix(file).unwrap_or(""),
            file.replacen(sib_stem, stem, 1)
        );
        let state = if pool.contains(&want) || root.join(&want).exists() {
            "đã có"
        } else {
            "chưa có"
        };
        out.push(format!(
            "Test: `{sib}` có {t} → test cho file này: {want} ({state})"
        ));
    } else if !sibs.is_empty() && !reuse::is_test_path(rel) {
        out.push("Test: không thấy test cho các file bên cạnh.".into());
    }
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

    #[test]
    fn suy_ra_ten_va_test() {
        assert_eq!(case_of("users_controller"), Some("snake_case"));
        assert_eq!(case_of("UserCard"), Some("PascalCase"));
        assert_eq!(case_of("useAuth"), Some("camelCase"));
        assert_eq!(case_of("user-card"), Some("kebab-case"));
        assert_eq!(case_of("index"), None);
        assert_eq!(pascal("users_controller"), "UsersController");
        assert_eq!(type_suffix("UsersController"), Some("Controller"));
        assert_eq!(type_suffix("User"), None);
        assert_eq!(type_suffix("Admin::User"), None);
        assert_eq!(type_suffix("Admin::UsersController"), Some("Controller"));
        assert_eq!(
            test_key("spec/a/users_controller_spec.rb"),
            "users_controller"
        );
        assert_eq!(test_key("src/a/UserCard.spec.ts"), "UserCard");
        assert_eq!(test_key("tests/UserServiceTests.cs"), "UserService");
        assert_eq!(test_key("tests/test_user.py"), "user");
    }

    #[cfg(feature = "ruby")]
    #[test]
    fn context_controller_moi_trong_rails() {
        let d = repo();
        let r = d.path();
        for name in ["users", "posts", "comments"] {
            let class = pascal(&format!("{name}_controller"));
            write(
                r,
                &format!("app/controllers/{name}_controller.rb"),
                &format!(
                    "class {class} < ApplicationController\n  def index\n  end\n\n  def show\n  end\nend\n"
                ),
            );
        }
        write(
            r,
            "spec/controllers/users_controller_spec.rb",
            "describe UsersController do\nend\n",
        );
        write(
            r,
            "app/models/order.rb",
            "class Order\n  # Tổng tiền của đơn\n  def total_price\n  end\nend\n",
        );
        write(
            r,
            "app/services/order_mailer_service.rb",
            "class OrderMailerService\nend\n",
        );
        write(
            r,
            ".aiguard.yml",
            "version: 1\nlanguages: [ruby]\nversions: {ruby: \"3.3.3\", rails: \"7.1.3\"}\nreuse_roots: [app/services]\ngolden_examples: {controller: app/controllers/users_controller.rb}\n",
        );
        let engine = Engine::load(r).unwrap();
        let mut reg = Registry::open(&engine).unwrap();
        let text = context_text(
            &engine,
            &mut reg,
            "app/controllers/orders_controller.rb",
            Sections::ALL,
        )
        .unwrap();
        for want in [
            "# `app/controllers/orders_controller.rb` (file mới, vai trò controller)",
            "Ngôn ngữ: ruby (module ruby). Workspace (gốc): version [rails 7.1.3, ruby 3.3.3]",
            "Mẫu chuẩn (golden_examples.controller): app/controllers/users_controller.rb",
            "    1: class UsersController < ApplicationController",
            "File cùng thư mục (3): ",
            "Quy ước: tên file snake_case (3/3)",
            "Quy ước: tên class *Controller (3/3)",
            "Quy ước: class chính trùng tên file (3/3) → file này: `OrdersController`",
            "Test: `app/controllers/users_controller.rb` có spec/controllers/users_controller_spec.rb → test cho file này: spec/controllers/orders_controller_spec.rb (chưa có)",
            "Có sẵn liên quan `orders`",
            "- class OrderMailerService [reuse] app/services/order_mailer_service.rb:1",
            "- class Order app/models/order.rb:1",
        ] {
            assert!(text.contains(want), "thiếu `{want}`:\n{text}");
        }
        // Có checkpoint review cho controller (endpoint mới).
        assert!(text.contains("Review sẽ hỏi"), "{text}");
        assert!(text.contains("Luật"), "{text}");
        assert!(text.len() < 3000, "{} ký tự:\n{text}", text.len());
        // Chỉ xin một phần: phần khác không in; tên phần lạ là lỗi.
        let only = context_text(
            &engine,
            &mut reg,
            "app/controllers/orders_controller.rb",
            Sections::parse(&["rules"]).unwrap(),
        )
        .unwrap();
        assert!(
            only.contains("Luật") && !only.contains("File cùng"),
            "{only}"
        );
        assert!(
            !only.contains("Mẫu chuẩn") && !only.contains("Có sẵn"),
            "{only}"
        );
        assert!(Sections::parse(&["rule"]).is_err());
        assert_eq!(Sections::parse::<&str>(&[]).unwrap(), Sections::ALL);
        // Tên file sai quy ước được nhắc.
        let text = context_text(
            &engine,
            &mut reg,
            "app/controllers/OrdersController.rb",
            Sections::ALL,
        )
        .unwrap();
        assert!(
            text.contains("`OrdersController` đang là PascalCase, đổi cho khớp"),
            "{text}"
        );
    }

    #[test]
    fn context_ngon_ngu_chua_co_module_van_co_quy_uoc() {
        let d = repo();
        let r = d.path();
        write(r, "Sources/Auth/LoginView.swift", "struct LoginView {}\n");
        write(r, "Sources/Auth/SignupView.swift", "struct SignupView {}\n");
        let engine = Engine::load(r).unwrap();
        let mut reg = Registry::open(&engine).unwrap();
        let text = context_text(
            &engine,
            &mut reg,
            "Sources/Auth/ResetView.swift",
            Sections::ALL,
        )
        .unwrap();
        for want in [
            "(chưa có module: luật chung core vẫn chạy)",
            "File cùng thư mục (2): ",
            "Quy ước: tên file PascalCase (2/2)",
            "Quy ước: tên class *View (2/2)",
            "file này: `ResetView`",
        ] {
            assert!(text.contains(want), "thiếu `{want}`:\n{text}");
        }
    }
}
