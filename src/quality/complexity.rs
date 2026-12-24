//! Độ phức tạp của hàm: chỉ báo hàm mới vượt ngưỡng, hoặc hàm có số đo vượt ngưỡng tăng so với bản
//! trước. Hàm cũ đã lớn mà thay đổi không làm tệ hơn thì không báo (không bắt AI trả nợ cũ).

use super::{Ctx, Site, finding, level, repo_texts};
use crate::ast::metrics::{self, FnMetrics};
use crate::config::ComplexityConfig;
use crate::engine::Engine;
use crate::finding::Finding;
use anyhow::{Context, Result};
use std::collections::HashMap;

pub const CYCLOMATIC: &str = "quality.complexity.cyclomatic";
pub const NESTING: &str = "quality.complexity.nesting";
pub const LENGTH: &str = "quality.complexity.length";
pub const PARAMS: &str = "quality.complexity.params";

/// Một số đo: (id luật, tên hiển thị, giá trị, ngưỡng, cách sửa).
fn measures(
    m: &FnMetrics,
    c: &ComplexityConfig,
) -> [(&'static str, &'static str, usize, usize, &'static str); 4] {
    [
        (
            CYCLOMATIC,
            "độ phức tạp vòng (cyclomatic)",
            m.cyclomatic,
            c.max_cc,
            "Tách từng nhánh thành hàm nhỏ có tên rõ nghĩa (extract method), xử lý trường hợp đặc biệt bằng guard clause / return sớm, thay chuỗi if / case dài bằng bảng tra (hash / map) hoặc đa hình.",
        ),
        (
            NESTING,
            "độ lồng if / loop",
            m.nesting,
            c.max_nesting,
            "Làm phẳng bằng guard clause / return sớm (next / continue trong vòng lặp), tách thân vòng lặp hoặc nhánh sâu thành hàm riêng.",
        ),
        (
            LENGTH,
            "số dòng",
            m.lines,
            c.max_fn_lines,
            "Tách hàm theo từng bước (extract method), mỗi hàm một việc; đoạn giống code có sẵn thì gọi lại hàm đó.",
        ),
        (
            PARAMS,
            "số tham số",
            m.params,
            c.max_params,
            "Gom tham số đi cùng nhau thành một object / struct / hash tuỳ chọn (keyword args), hoặc tách hàm theo trách nhiệm.",
        ),
    ]
}

/// File được đo: có grammar, không phải test, không bị `ignore` / `complexity.exclude`.
fn measured(engine: &Engine, rel: &str) -> Result<bool> {
    let cfg = engine.cfg.complexity_for(rel);
    Ok(crate::ast::has_grammar(rel)
        && !engine.is_ignored(rel)
        && !super::is_test_path(rel)
        && !super::globs(&cfg.exclude, "complexity.exclude")?.is_match(rel))
}

fn functions(rel: &str, text: &str) -> Result<Vec<FnMetrics>> {
    match metrics::functions(rel, text) {
        Some(r) => r.with_context(|| format!("parse `{rel}`")),
        None => Ok(Vec::new()),
    }
}

/// Vi phạm độ phức tạp mới của `rel` khi đổi từ `prev` (`None` = file mới) thành `now`.
pub fn check(engine: &Engine, rel: &str, now: &str, prev: Option<&str>) -> Result<Vec<Finding>> {
    if !measured(engine, rel)? {
        return Ok(Vec::new());
    }
    let cfg = engine.cfg.complexity_for(rel);
    let ids = [CYCLOMATIC, NESTING, LENGTH, PARAMS];
    if ids
        .iter()
        .all(|id| level(engine, id, cfg.severity).is_none())
    {
        return Ok(Vec::new());
    }
    let before = match prev {
        Some(p) => functions(rel, p)?,
        None => Vec::new(),
    };
    // Khớp hàm theo tên đầy đủ + thứ tự xuất hiện (hai hàm trùng tên trong file vẫn tách được).
    let mut old: HashMap<(String, usize), &FnMetrics> = HashMap::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for m in &before {
        let q = m.symbol.qualified();
        let n = seen.entry(q.clone()).or_default();
        old.insert((q, *n), m);
        *n += 1;
    }
    seen.clear();
    let inline = super::inline_tests(rel, now)?;
    let mut out = Vec::new();
    for m in functions(rel, now)? {
        if super::within(&inline, m.symbol.line) {
            continue;
        }
        let q = m.symbol.qualified();
        let n = seen.entry(q.clone()).or_default();
        let was = old.get(&(q.clone(), *n)).copied();
        *n += 1;
        let was_measures = was.map(|w| measures(w, &cfg));
        for (i, (id, label, value, max, fix)) in measures(&m, &cfg).into_iter().enumerate() {
            let Some(sev) = level(engine, id, cfg.severity) else {
                continue;
            };
            if value <= max {
                continue;
            }
            let message = match &was_measures {
                None => format!("Hàm mới `{q}`: {label} {value}, vượt ngưỡng {max}."),
                Some(w) if w[i].2 >= value => continue,
                Some(w) => format!(
                    "`{q}`: {label} tăng {} -> {value}, vượt ngưỡng {max} (hàm cũ đã lớn thì đừng làm tệ hơn).",
                    w[i].2
                ),
            };
            let site = Site {
                path: rel,
                text: now,
                line: m.symbol.line,
            };
            out.extend(finding(site, id, sev, &q, message, fix));
        }
    }
    Ok(out)
}

/// Một hàm trong bảng xếp hạng: file, số đo, các số đo vượt ngưỡng.
type Ranked = (String, FnMetrics, Vec<&'static str>);

/// Số đo của mọi hàm trong phạm vi (song song theo file), kèm số đo vượt ngưỡng của từng hàm.
fn measure_repo(engine: &Engine, scope: Option<&str>) -> Result<(usize, Vec<Ranked>)> {
    let prefix = scope
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches('/').to_string());
    let in_scope = |rel: &str| {
        prefix
            .as_deref()
            .is_none_or(|p| rel == p || rel.strip_prefix(p).is_some_and(|r| r.starts_with('/')))
    };
    let ctx = Ctx {
        engine,
        overrides: HashMap::new(),
    };
    let exclude = super::globs(&engine.cfg.complexity.exclude, "complexity.exclude")?;
    let per_file = repo_texts(
        &ctx,
        |rel| {
            in_scope(rel)
                && crate::ast::has_grammar(rel)
                && !engine.is_ignored(rel)
                && !super::is_test_path(rel)
                && !exclude.is_match(rel)
        },
        |rel, text| {
            let inline = super::inline_tests(rel, text)?;
            let mut fns = functions(rel, text)?;
            fns.retain(|m| !super::within(&inline, m.symbol.line));
            Ok(Some(fns))
        },
    )?;
    let files = per_file.len();
    let mut all = Vec::new();
    for (rel, fns) in per_file {
        let cfg = engine.cfg.complexity_for(&rel);
        for m in fns {
            let exceeded = measures(&m, &cfg)
                .into_iter()
                .filter(|(_, _, v, max, _)| v > max)
                .map(|(id, ..)| id.rsplit('.').next().unwrap_or(id))
                .collect();
            all.push((rel.clone(), m, exceeded));
        }
    }
    Ok((files, all))
}

/// Phần độ phức tạp của `aiguard audit`: 10 hàm vượt ngưỡng cyclomatic nặng nhất.
pub fn audit(engine: &Engine) -> Result<String> {
    let top = ranking(engine, None, 10, engine.cfg.complexity.max_cc + 1)?;
    Ok(format!(
        "Độ phức tạp của hàm (AST; chỉ hàm mới / bị làm tệ hơn mới bị báo khi sửa):\n{top}"
    ))
}

/// Bảng xếp hạng hàm phức tạp nhất (CLI `aiguard complexity`, MCP `aiguard_complexity`, `audit`).
pub fn ranking(engine: &Engine, scope: Option<&str>, top: usize, min_cc: usize) -> Result<String> {
    let (files, mut all) = measure_repo(engine, scope)?;
    if files == 0 {
        anyhow::bail!(
            "không có file code nào (trừ test) trong `{}` của repo {}: kiểm lại `path` (tương đối từ thư mục Claude chạy, hoặc từ gốc `repo`)",
            scope.unwrap_or("."),
            engine.root.display()
        );
    }
    let total = all.len();
    let count = |name: &str| all.iter().filter(|r| r.2.contains(&name)).count();
    let c = &engine.cfg.complexity;
    let head = format!(
        "{total} hàm trong {files} file (không tính test). Vượt ngưỡng (cc > {}, lồng > {}, dòng > {}, tham số > {}): cyclomatic {}, nesting {}, length {}, params {}.",
        c.max_cc,
        c.max_nesting,
        c.max_fn_lines,
        c.max_params,
        count("cyclomatic"),
        count("nesting"),
        count("length"),
        count("params"),
    );
    all.retain(|r| r.1.cyclomatic >= min_cc);
    all.sort_by(|a, b| {
        let key = |r: &Ranked| {
            (
                std::cmp::Reverse((r.1.cyclomatic, r.1.nesting, r.1.lines)),
                r.0.clone(),
                r.1.symbol.line,
            )
        };
        key(a).cmp(&key(b))
    });
    let shown = if all.len() > top {
        format!(", {top} hàm đầu")
    } else {
        String::new()
    };
    let mut out = vec![format!(
        "{head} {} hàm có cc >= {min_cc}{shown}:",
        all.len()
    )];
    for (rel, m, exceeded) in all.iter().take(top) {
        let mark = if exceeded.is_empty() {
            String::new()
        } else {
            format!("  [vượt: {}]", exceeded.join(", "))
        };
        out.push(format!(
            "{rel}:{}  cc={} lồng={} dòng={} tham_số={}  {}{mark}",
            m.symbol.line,
            m.cyclomatic,
            m.nesting,
            m.lines,
            m.params,
            m.symbol.qualified()
        ));
    }
    if crate::ast::grammar_ids().is_empty() {
        out.push("(bản build không có grammar AST nào: không đo được hàm)".into());
    }
    Ok(out.join("\n"))
}
