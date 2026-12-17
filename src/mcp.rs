//! MCP server qua stdio (JSON-RPC 2.0, mỗi dòng một message).
//!
//! Hai nhóm tool:
//! - Guard: luật áp cho file, kiểm vi phạm mới, thêm luật từ lỗi review.
//! - Đọc tiết kiệm token: outline file, đọc đúng một hàm / class, tìm chỗ dùng có giới hạn,
//!   để AI không phải đọc cả file lớn chỉ để tìm một đoạn.

use crate::engine::{Engine, Source, decode};
use crate::finding::Severity;
use crate::rule::Stage;
use crate::{git, lang, promote, report};
use anyhow::{Context, Result, bail};
use regex::{Regex, RegexBuilder};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const SUPPORTED_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
/// Giới hạn đầu ra của tool đọc, để một lần gọi không ngốn hết context.
const MAX_LINES: usize = 400;

fn tools() -> Value {
    json!([
        {
            "name": "codeguard_rules",
            "description": "Liệt kê luật codeguard áp cho một file (hoặc một ngôn ngữ). Gọi TRƯỚC khi viết code để biết điều cấm và cách viết đúng.",
            "inputSchema": {"type": "object", "properties": {
                "path": {"type": "string", "description": "Đường dẫn file sắp sửa/tạo (tương đối từ gốc repo hoặc tuyệt đối)."},
                "language": {"type": "string", "description": "Id ngôn ngữ (ruby, typescript, python...) nếu chưa có file."}
            }}
        },
        {
            "name": "codeguard_check_file",
            "description": "Kiểm tra một file: trả về vi phạm MỚI so với HEAD (nợ cũ không tính).",
            "inputSchema": {"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}}}
        },
        {
            "name": "codeguard_check_changes",
            "description": "Kiểm tra mọi file đã đổi so với HEAD. Gọi trước khi báo hoàn thành.",
            "inputSchema": {"type": "object", "properties": {
                "repo": {"type": "string", "description": "Một đường dẫn nằm trong repo cần kiểm (tuyệt đối, hoặc tương đối từ thư mục Claude chạy). Bỏ trống: repo nơi Claude chạy."}
            }}
        },
        {
            "name": "codeguard_review",
            "description": "Câu hỏi review theo vùng rủi ro mà diff chạm tới (endpoint, code dùng chung, migration, fallback, gọi ngoài, cache, test, lockfile, hạ tầng). Dùng trước khi báo hoàn thành và khi review PR (truyền base, ví dụ origin/main).",
            "inputSchema": {"type": "object", "properties": {
                "base": {"type": "string", "description": "Ref gốc để so như diff của PR. Bỏ trống: working tree so với HEAD."},
                "repo": {"type": "string", "description": "Một đường dẫn nằm trong repo cần kiểm (tuyệt đối, hoặc tương đối từ thư mục Claude chạy). Bỏ trống: repo nơi Claude chạy."}
            }}
        },
        {
            "name": "codeguard_outline",
            "description": "Mục lục của file hoặc thư mục: các dòng khai báo class / module / hàm kèm số dòng. Dùng thay cho đọc cả file để tìm chỗ cần sửa.",
            "inputSchema": {"type": "object", "required": ["path"], "properties": {
                "path": {"type": "string", "description": "File hoặc thư mục (thư mục: quét đệ quy, tối đa 400 dòng kết quả)."}
            }}
        },
        {
            "name": "codeguard_read_symbol",
            "description": "Đọc đúng thân một hàm / class / module theo tên (kèm số dòng), không đọc cả file.",
            "inputSchema": {"type": "object", "required": ["path", "name"], "properties": {
                "path": {"type": "string"},
                "name": {"type": "string", "description": "Tên như trong outline, ví dụ `perform`, `self.call`, `UserService`."}
            }}
        },
        {
            "name": "codeguard_search",
            "description": "Tìm chuỗi / regex trong repo (tôn trọng .gitignore), trả `file:dòng: nội dung`. Dùng để tìm hàm có sẵn trước khi viết mới, hoặc tìm chỗ gọi trước khi đổi chữ ký.",
            "inputSchema": {"type": "object", "required": ["query"], "properties": {
                "query": {"type": "string"},
                "regex": {"type": "boolean", "description": "true = query là regex (cú pháp Rust). Mặc định tìm chuỗi thường."},
                "path": {"type": "string", "description": "Chỉ tìm trong thư mục / file này."},
                "limit": {"type": "integer", "description": "Số kết quả tối đa (mặc định 50, tối đa 400)."},
                "repo": {"type": "string", "description": "Một đường dẫn nằm trong repo cần kiểm (tuyệt đối, hoặc tương đối từ thư mục Claude chạy). Bỏ trống: repo nơi Claude chạy."}
            }}
        },
        {
            "name": "codeguard_promote_rule",
            "description": "Biến lỗi bắt được khi review thành luật MỚI trong promoted.yml (không sửa được luật đã có). Bắt buộc có ví dụ bad; trả về số chỗ đang khớp trong repo để soát bắt nhầm. Chỉ dùng khi người dùng yêu cầu; nên chạy dry_run trước.",
            "inputSchema": {"type": "object", "required": ["id", "pattern", "message", "bad_examples"], "properties": {
                "id": {"type": "string", "description": "Dạng project.<nhóm>.<tên>"},
                "pattern": {"type": "string", "description": "Regex cú pháp Rust (không lookaround), so từng dòng."},
                "not_pattern": {"type": "string"},
                "message": {"type": "string"},
                "fix": {"type": "string", "description": "Cách sửa đúng."},
                "severity": {"type": "string", "enum": ["error", "warning"]},
                "languages": {"type": "array", "items": {"type": "string"}},
                "paths": {"type": "array", "items": {"type": "string"}},
                "exclude": {"type": "array", "items": {"type": "string"}},
                "files": {"type": "string", "enum": ["all", "source", "test"]},
                "scope": {"type": "string", "enum": ["code", "comment", "any"]},
                "bad_examples": {"type": "array", "items": {"type": "string"}},
                "good_examples": {"type": "array", "items": {"type": "string"}},
                "requires": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Điều kiện version, ví dụ {\"rails\": \">=7\"}."},
                "dry_run": {"type": "boolean", "description": "true = chỉ chạy thử, không ghi file."},
                "repo": {"type": "string", "description": "Một đường dẫn nằm trong repo cần kiểm (tuyệt đối, hoặc tương đối từ thư mục Claude chạy). Bỏ trống: repo nơi Claude chạy."}
            }}
        }
    ])
}

fn str_arg(a: &Value, key: &str) -> Result<Option<String>> {
    match a.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => bail!("`{key}` phải là chuỗi"),
    }
}

fn required(a: &Value, key: &str) -> Result<String> {
    str_arg(a, key)?
        .filter(|s| !s.is_empty())
        .with_context(|| format!("thiếu `{key}`"))
}

/// Dấu thời gian của cấu hình + từng file luật dự án.
type Stamp = Vec<(PathBuf, Option<SystemTime>)>;

/// Dấu thời gian của cấu hình + luật dự án; đổi thì nạp lại Engine.
fn stamp(root: &Path) -> Result<Stamp> {
    let mtime = |p: &Path| -> Result<Option<SystemTime>> {
        match std::fs::metadata(p) {
            Ok(m) => Ok(Some(m.modified()?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("đọc {}", p.display())),
        }
    };
    let cfg = root.join(crate::config::CONFIG_FILE);
    let mut out = vec![(cfg.clone(), mtime(&cfg)?)];
    let rules_dir = match crate::config::Config::load(root) {
        Ok(c) => root.join(c.rules_dir),
        // Cấu hình hỏng: Engine::load sẽ báo lỗi rõ ràng.
        Err(_) => return Ok(out),
    };
    if rules_dir.is_dir() {
        let mut entries = Vec::new();
        for e in std::fs::read_dir(&rules_dir)? {
            let p = e?.path();
            let t = mtime(&p)?;
            entries.push((p, t));
        }
        entries.sort();
        out.extend(entries);
    }
    Ok(out)
}

pub struct Server {
    /// Thư mục Claude chạy (gốc repo nếu nằm trong repo): đường dẫn tương đối tính từ đây.
    root: PathBuf,
    /// Engine theo từng repo. Một server đăng ký ở mức user phục vụ mọi repo trên máy.
    cache: HashMap<PathBuf, (Stamp, Engine)>,
}

impl Server {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            cache: HashMap::new(),
        }
    }

    /// Repo chứa đường dẫn mà tool nhắc tới (`path`, hoặc `repo` cho tool không có `path`);
    /// không nhắc tới đường dẫn nào thì là thư mục Claude chạy.
    fn root_for(&self, a: &Value) -> Result<PathBuf> {
        let raw = match str_arg(a, "path")? {
            Some(p) if !p.is_empty() => p,
            _ => match str_arg(a, "repo")? {
                Some(p) if !p.is_empty() => p,
                _ => return Ok(self.root.clone()),
            },
        };
        let raw = crate::engine::expand_home(&raw);
        let abs = crate::engine::resolve(&self.root.join(raw));
        // Đường dẫn có thể chưa tồn tại (file sắp tạo): lấy thư mục gần nhất có thật.
        let mut dir = Some(abs.as_path());
        while let Some(d) = dir {
            if d.is_dir() {
                return Ok(git::toplevel(d)?.unwrap_or_else(|| self.root.clone()));
            }
            dir = d.parent();
        }
        Ok(self.root.clone())
    }

    fn engine(&mut self, root: &Path) -> Result<&Engine> {
        let now = stamp(root)?;
        if self.cache.get(root).is_none_or(|(s, _)| *s != now) {
            let engine = Engine::load(root)?;
            self.cache.insert(root.to_path_buf(), (now, engine));
        }
        Ok(&self.cache[root].1)
    }

    fn call_tool(&mut self, name: &str, a: &Value) -> Result<String> {
        let root = self.root_for(a)?;
        if matches!(name, "codeguard_check_changes" | "codeguard_review")
            && git::toplevel(&root)?.is_none()
        {
            bail!(
                "{} không phải repo git: truyền `repo` là một đường dẫn trong repo cần kiểm",
                root.display()
            );
        }
        // Đường dẫn tương đối tính từ thư mục Claude chạy, không phải từ gốc repo tìm được.
        let base = self.root.clone();
        let engine = self.engine(&root)?;
        let rel_of = |key: &str| -> Result<String> {
            let p = required(a, key)?;
            let abs = base.join(crate::engine::expand_home(&p));
            engine
                .relative(&abs.to_string_lossy())
                .with_context(|| format!("`{p}` nằm ngoài repo {}", engine.root.display()))
        };
        match name {
            "codeguard_rules" => {
                let rel = match str_arg(a, "path")? {
                    Some(_) => Some(rel_of("path")?),
                    None => None,
                };
                let language = match (&rel, str_arg(a, "language")?) {
                    (Some(r), _) => lang::detect(r),
                    (None, Some(id)) => Some(
                        lang::by_id(&id).with_context(|| format!("không biết ngôn ngữ `{id}`"))?,
                    ),
                    (None, None) => None,
                };
                Ok(rules_text(engine, rel.as_deref(), language))
            }
            "codeguard_check_file" => {
                let rel = rel_of("path")?;
                let Source::Text(text) = engine.read_source(&rel)? else {
                    bail!(
                        "`{rel}` không tồn tại, quá lớn, hoặc không phải file nguồn codeguard quét"
                    );
                };
                let prev = engine.head_content(&rel)?;
                let mut new = engine.delta(&rel, &text, prev.as_deref(), Stage::Session);
                if let Some(prev) = &prev {
                    new.extend(engine.test_shrink(&rel, &text, prev, Stage::Session));
                }
                Ok(if new.is_empty() {
                    format!("`{rel}`: không có vi phạm mới.")
                } else {
                    report::for_agent(&new)
                })
            }
            "codeguard_check_changes" => {
                let new = engine.check_changed(Stage::Session)?;
                Ok(if new.is_empty() {
                    "Không có vi phạm mới trong các file đã đổi.".into()
                } else {
                    report::for_agent(&new)
                })
            }
            "codeguard_review" => crate::review_text(engine, str_arg(a, "base")?.as_deref()),
            "codeguard_outline" => outline(engine, &rel_of("path")?),
            "codeguard_read_symbol" => read_symbol(engine, &rel_of("path")?, &required(a, "name")?),
            "codeguard_search" => {
                let scope = match str_arg(a, "path")? {
                    Some(_) => Some(rel_of("path")?),
                    None => None,
                };
                let limit = match a.get("limit") {
                    None | Some(Value::Null) => 50,
                    Some(v) => v
                        .as_u64()
                        .filter(|n| (1..=MAX_LINES as u64).contains(n))
                        .with_context(|| format!("`limit` phải là số 1..{MAX_LINES}"))?
                        as usize,
                };
                let is_regex = match a.get("regex") {
                    None | Some(Value::Null) => false,
                    Some(v) => v.as_bool().context("`regex` phải là true/false")?,
                };
                search(
                    engine,
                    &required(a, "query")?,
                    is_regex,
                    scope.as_deref(),
                    limit,
                )
            }
            "codeguard_promote_rule" => {
                let dry = match a.get("dry_run") {
                    None | Some(Value::Null) => false,
                    Some(v) => v.as_bool().context("`dry_run` phải là true/false")?,
                };
                let def = promote::def_from_json(a)?;
                let outcome = promote::promote(engine, def, dry, promote::Caller::Agent)?;
                Ok(serde_json::to_string_pretty(&outcome)?)
            }
            other => bail!("tool không tồn tại: {other}"),
        }
    }

    pub fn handle(&mut self, req: &Value) -> Option<Value> {
        let id = req.get("id")?.clone(); // notification: không trả lời
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);
        let result = match method {
            "initialize" => {
                let asked = params.get("protocolVersion").and_then(Value::as_str);
                let version = asked
                    .filter(|v| SUPPORTED_VERSIONS.contains(v))
                    .unwrap_or(SUPPORTED_VERSIONS[0]);
                Ok(json!({
                    "protocolVersion": version,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "codeguard", "version": env!("CARGO_PKG_VERSION")},
                    "instructions": crate::hook::GUIDANCE,
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({"tools": tools()})),
            "tools/call" => match params.get("name").and_then(Value::as_str) {
                None => Err(json!({"code": -32602, "message": "thiếu params.name"})),
                Some(name) => {
                    let args = params.get("arguments").cloned().unwrap_or(json!({}));
                    // Lỗi của tool trả về dạng isError để AI đọc được, không phải lỗi giao thức.
                    Ok(match self.call_tool(name, &args) {
                        Ok(text) => json!({"content": [{"type": "text", "text": text}]}),
                        Err(e) => {
                            json!({"content": [{"type": "text", "text": format!("{e:#}")}], "isError": true})
                        }
                    })
                }
            },
            _ => Err(json!({"code": -32601, "message": format!("method không hỗ trợ: {method}")})),
        };
        Some(match result {
            Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
            Err(e) => json!({"jsonrpc": "2.0", "id": id, "error": e}),
        })
    }
}

fn rules_text(engine: &Engine, rel: Option<&str>, language: Option<&lang::Language>) -> String {
    let mut out = String::new();
    for r in engine.active_rules(rel.unwrap_or("")) {
        let applies = match (language, rel) {
            (Some(l), Some(p)) => r.applies_to(p, l, l.is_test_file(p), Stage::Session),
            (Some(l), None) => r
                .def
                .languages
                .iter()
                .any(|x| x == l.id || (x == "*" && l.id != "text")),
            (None, _) => true,
        };
        if !applies {
            continue;
        }
        let sev = if r.def.severity == Severity::Error {
            "error"
        } else {
            "warning"
        };
        out += &format!("- [{sev}] {}: {}", r.def.id, r.def.message);
        if let Some(fix) = &r.def.fix {
            out += &format!(" Cách đúng: {fix}");
        }
        out.push('\n');
    }
    if out.is_empty() {
        "Không có luật nào áp dụng.".into()
    } else {
        out
    }
}

fn source_text(engine: &Engine, rel: &str) -> Result<String> {
    match engine.read_source(rel)? {
        Source::Text(t) => Ok(t),
        Source::Missing => bail!("`{rel}` không tồn tại"),
        Source::TooLarge => bail!("`{rel}` lớn hơn max_file_bytes"),
        Source::Unsupported => bail!("`{rel}` không phải file nguồn codeguard nhận diện"),
    }
}

/// Các dòng khai báo của một file: (số dòng, tên, nội dung dòng).
fn symbols(rel: &str, text: &str) -> Result<Vec<(usize, String, String)>> {
    let language =
        lang::detect(rel).with_context(|| format!("không nhận diện được ngôn ngữ của `{rel}`"))?;
    let re = language
        .symbol_re()
        .with_context(|| format!("ngôn ngữ `{}` chưa hỗ trợ outline", language.id))?;
    Ok(text
        .lines()
        .enumerate()
        .filter_map(|(i, l)| {
            re.captures(l)
                .map(|c| (i + 1, c["name"].to_string(), l.trim_end().to_string()))
        })
        .collect())
}

fn outline(engine: &Engine, rel: &str) -> Result<String> {
    let dir = engine.root.join(rel);
    let files: Vec<String> = if dir.is_dir() {
        let prefix = format!("{}/", rel.trim_end_matches('/'));
        engine
            .all_files()?
            .into_iter()
            .filter(|f| rel.is_empty() || f.starts_with(&prefix))
            .filter(|f| lang::detect(f).is_some_and(|l| l.symbol_re().is_some()))
            .collect()
    } else {
        vec![rel.to_string()]
    };
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    for f in &files {
        // Thư mục: bỏ qua file quá lớn / không đọc được và ghi chú; một file thì báo lỗi rõ.
        let text = match engine.read_source(f)? {
            Source::Text(t) => t,
            _ if files.len() > 1 => {
                skipped.push(f.as_str());
                continue;
            }
            _ => source_text(engine, f)?,
        };
        let syms = symbols(f, &text)?;
        if files.len() > 1 {
            out.push(format!("## {f}"));
        }
        for (n, _, line) in syms {
            out.push(format!("{n}: {line}"));
        }
        if out.len() >= MAX_LINES {
            out.truncate(MAX_LINES);
            out.push(format!(
                "... (cắt ở {MAX_LINES} dòng; gọi outline cho thư mục / file hẹp hơn)"
            ));
            break;
        }
    }
    if !skipped.is_empty() {
        out.push(format!(
            "(bỏ qua {} file lớn hơn max_file_bytes: {})",
            skipped.len(),
            skipped.join(", ")
        ));
    }
    Ok(if out.is_empty() {
        format!("`{rel}`: không có dòng khai báo nào.")
    } else {
        out.join("\n")
    })
}

/// Dòng cuối của khối bắt đầu ở `start`: dòng không rỗng đầu tiên thụt lề bằng hoặc ít hơn,
/// tính cả dòng đóng (`end`, `}`) nếu có.
fn block_end(lines: &[&str], start: usize) -> usize {
    let indent = |l: &str| l.len() - l.trim_start().len();
    let base = indent(lines[start]);
    // Danh sách tham số kéo nhiều dòng: thân khối bắt đầu sau dòng đóng ngoặc.
    // Ngoặc trong comment / chuỗi có thể làm lệch đếm: không cân bằng trong vài dòng thì coi
    // khai báo nằm trên một dòng.
    const MAX_HEAD: usize = 20;
    let mut head = start;
    let mut depth = 0i32;
    for (j, l) in lines.iter().enumerate().skip(start).take(MAX_HEAD) {
        for ch in l.chars() {
            match ch {
                '(' | '[' => depth += 1,
                ')' | ']' => depth -= 1,
                _ => {}
            }
        }
        if depth <= 0 {
            head = j;
            break;
        }
    }
    let start = head;
    let mut end = start;
    for (j, l) in lines.iter().enumerate().skip(start + 1) {
        let t = l.trim();
        if t.is_empty() {
            continue;
        }
        if indent(l) <= base {
            let opens = j == start + 1 && t.starts_with('{');
            let closes = t.starts_with('}')
                || t.starts_with(')')
                || t.starts_with(']')
                || t == "end"
                || t.starts_with("end ")
                || t.starts_with("end.")
                || t.starts_with("end)");
            if opens {
                end = j;
                continue;
            }
            if closes {
                end = j;
            }
            break;
        }
        end = j;
    }
    end
}

fn read_symbol(engine: &Engine, rel: &str, name: &str) -> Result<String> {
    let text = source_text(engine, rel)?;
    let lines: Vec<&str> = text.lines().collect();
    let found: Vec<usize> = symbols(rel, &text)?
        .into_iter()
        .filter(|(_, n, _)| n == name || n.rsplit([':', '.']).next() == Some(name))
        .map(|(line, _, _)| line - 1)
        .collect();
    if found.is_empty() {
        bail!("không thấy `{name}` trong `{rel}`; gọi codeguard_outline để xem tên đúng");
    }
    let mut out = Vec::new();
    for start in found.into_iter().take(5) {
        let end = block_end(&lines, start).min(start + MAX_LINES - 1);
        out.push(format!("## {rel}:{}-{}", start + 1, end + 1));
        for (i, l) in lines.iter().enumerate().take(end + 1).skip(start) {
            out.push(format!("{}| {l}", i + 1));
        }
    }
    Ok(out.join("\n"))
}

fn search(
    engine: &Engine,
    query: &str,
    is_regex: bool,
    scope: Option<&str>,
    limit: usize,
) -> Result<String> {
    let re: Regex = if is_regex {
        Regex::new(query).context("regex sai")?
    } else {
        RegexBuilder::new(&regex::escape(query)).build()?
    };
    // Phạm vi rỗng (`.` / gốc repo) = cả repo.
    let scope = scope.filter(|s| !s.is_empty());
    let prefix = scope.map(|s| format!("{}/", s.trim_end_matches('/')));
    let mut out = Vec::new();
    let mut more = false;
    'files: for f in engine.all_files()? {
        if let (Some(s), Some(p)) = (scope, &prefix)
            && f != s
            && !f.starts_with(p.as_str())
        {
            continue;
        }
        let path = engine.root.join(&f);
        let meta = std::fs::metadata(&path).with_context(|| format!("đọc {}", path.display()))?;
        if meta.len() > engine.cfg.max_file_bytes {
            continue;
        }
        let bytes = std::fs::read(&path).with_context(|| format!("đọc {}", path.display()))?;
        if bytes.contains(&0) {
            continue; // file nhị phân
        }
        for (i, l) in decode(bytes).lines().enumerate() {
            if re.is_match(l) {
                if out.len() == limit {
                    more = true;
                    break 'files;
                }
                let l: String = l.trim().chars().take(200).collect();
                out.push(format!("{f}:{}: {l}", i + 1));
            }
        }
    }
    if out.is_empty() {
        return Ok(format!("Không thấy `{query}`."));
    }
    if more {
        out.push(format!(
            "... còn kết quả khác (đang giới hạn {limit}); thu hẹp `path` hoặc `query`."
        ));
    }
    Ok(out.join("\n"))
}

pub fn serve(root: &Path) -> Result<()> {
    let mut server = Server::new(root);
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(&line) {
            Ok(req) => server.handle(&req),
            Err(e) => Some(
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": e.to_string()}}),
            ),
        };
        if let Some(r) = resp {
            writeln!(stdout, "{r}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::testutil::{git, repo};

    fn call(s: &mut Server, name: &str, args: Value) -> (bool, String) {
        let r = s
            .handle(&json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": name, "arguments": args}}))
            .unwrap();
        (
            r["result"]["isError"] == true,
            r["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .to_string(),
        )
    }

    #[test]
    fn giao_thuc_co_ban() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Server::new(d.path());
        let init = s.handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})).unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
        assert!(
            init["result"]["instructions"]
                .as_str()
                .unwrap()
                .contains("codeguard_rules")
        );
        let init = s.handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}})).unwrap();
        assert_eq!(init["result"]["protocolVersion"], SUPPORTED_VERSIONS[0]);
        assert!(
            s.handle(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
                .is_none()
        );
        let list = s
            .handle(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
            .unwrap();
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"codeguard_outline") && names.contains(&"codeguard_promote_rule"));
        let unknown = s
            .handle(&json!({"jsonrpc": "2.0", "id": 3, "method": "x/y"}))
            .unwrap();
        assert_eq!(unknown["error"]["code"], -32601);
        let (_, text) = call(&mut s, "codeguard_rules", json!({"path": "spec/a_spec.rb"}));
        assert!(text.contains("ruby.test.focused") && !text.contains("js.console"));
        assert!(call(&mut s, "codeguard_rules", json!({"path": "/etc/passwd"})).0);
        assert!(call(&mut s, "codeguard_check_file", json!({})).0);
        assert!(call(&mut s, "khong_co", json!({})).0);
    }

    #[test]
    fn kiem_file_va_thay_doi() {
        let d = repo();
        std::fs::write(d.path().join("a.rb"), "x = g rescue nil\n").unwrap();
        git(d.path(), &["add", "."]);
        git(d.path(), &["commit", "-qm", "i"]);
        let mut s = Server::new(d.path());
        assert_eq!(
            call(&mut s, "codeguard_check_file", json!({"path": "a.rb"})),
            (false, "`a.rb`: không có vi phạm mới.".into())
        );
        std::fs::write(d.path().join("a.rb"), "x = g rescue nil\nbinding.pry\n").unwrap();
        let (err, text) = call(&mut s, "codeguard_check_file", json!({"path": "a.rb"}));
        assert!(
            !err && text.contains("ruby.debugger") && !text.contains("rescue-nil"),
            "{text}"
        );
        let (_, text) = call(&mut s, "codeguard_check_changes", json!({}));
        assert!(text.contains("ruby.debugger"), "{text}");
    }

    /// Server đăng ký ở mức user, Claude chạy ở thư mục cha của nhiều repo: mỗi lời gọi dùng repo
    /// chứa đường dẫn được nhắc tới, với cấu hình của repo đó.
    #[test]
    fn mot_server_phuc_vu_nhieu_repo() {
        let parent = tempfile::tempdir().unwrap();
        for (name, cfg) in [
            ("a", "version: 1\nlanguages: [ruby]\n"),
            (
                "b",
                "version: 1\nlanguages: [ruby]\nseverity: {ruby.debugger: off}\n",
            ),
        ] {
            let r = parent.path().join(name);
            std::fs::create_dir_all(&r).unwrap();
            git(&r, &["init", "-q"]);
            git(&r, &["config", "user.email", "t@t"]);
            git(&r, &["config", "user.name", "t"]);
            std::fs::write(r.join(".codeguard.yml"), cfg).unwrap();
            std::fs::write(r.join("x.rb"), "class X\n  def go\n  end\nend\n").unwrap();
            git(&r, &["add", "."]);
            git(&r, &["commit", "-qm", "i"]);
            std::fs::write(r.join("x.rb"), "binding.pry\n").unwrap();
        }
        let mut s = Server::new(parent.path());
        let (err, text) = call(&mut s, "codeguard_check_file", json!({"path": "a/x.rb"}));
        assert!(!err && text.contains("ruby.debugger"), "{text}");
        // Repo b tắt luật đó: cấu hình của đúng repo được dùng.
        let (err, text) = call(&mut s, "codeguard_check_file", json!({"path": "b/x.rb"}));
        assert!(!err && !text.contains("ruby.debugger"), "{text}");
        let abs = parent.path().join("a").to_string_lossy().into_owned();
        let (err, text) = call(&mut s, "codeguard_check_changes", json!({"repo": abs}));
        assert!(!err && text.contains("ruby.debugger"), "{text}");
        // File sắp tạo (chưa có) vẫn tìm được repo theo thư mục cha.
        let (err, text) = call(&mut s, "codeguard_rules", json!({"path": "a/app/new.rb"}));
        assert!(!err && text.contains("ruby."), "{text}");
        // Ngoài mọi repo: báo lỗi, không đọc.
        assert!(call(&mut s, "codeguard_outline", json!({"path": "/etc/hosts"})).0);
    }

    #[test]
    fn promote_qua_mcp_chi_them_moi_va_cache_nap_lai() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Server::new(d.path());
        let args = json!({"id": "project.no-axios", "pattern": "axios\\.get", "message": "m", "bad_examples": ["axios.get(u)"], "dry_run": true});
        let (err, text) = call(&mut s, "codeguard_promote_rule", args.clone());
        assert!(!err && text.contains("\"saved_to\": null"), "{text}");
        let mut write = args.clone();
        write["dry_run"] = json!(false);
        assert!(!call(&mut s, "codeguard_promote_rule", write.clone()).0);
        // Luật mới có hiệu lực ngay ở lần gọi sau (cache nạp lại theo mtime).
        let (_, text) = call(&mut s, "codeguard_rules", json!({}));
        assert!(text.contains("project.no-axios"), "{text}");
        let (err, text) = call(&mut s, "codeguard_promote_rule", write);
        assert!(err && text.contains("AI chỉ được thêm luật mới"), "{text}");
    }

    #[test]
    fn outline_doc_symbol_va_tim() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("app")).unwrap();
        std::fs::write(
            d.path().join("app/user.rb"),
            "class User\n  def name\n    @name\n  end\n\n  def self.find(id)\n    new\n  end\nend\n",
        )
        .unwrap();
        std::fs::write(
            d.path().join("app/a.js"),
            "export function load(x) {\n  return x;\n}\n",
        )
        .unwrap();
        let mut s = Server::new(d.path());
        let (_, text) = call(&mut s, "codeguard_outline", json!({"path": "app/user.rb"}));
        assert_eq!(text, "1: class User\n2:   def name\n6:   def self.find(id)");
        let (_, text) = call(&mut s, "codeguard_outline", json!({"path": "app"}));
        assert!(
            text.contains("## app/a.js") && text.contains("1: export function load(x) {"),
            "{text}"
        );
        let (_, text) = call(
            &mut s,
            "codeguard_read_symbol",
            json!({"path": "app/user.rb", "name": "find"}),
        );
        assert_eq!(
            text,
            "## app/user.rb:6-8\n6|   def self.find(id)\n7|     new\n8|   end"
        );
        let (_, text) = call(
            &mut s,
            "codeguard_read_symbol",
            json!({"path": "app/a.js", "name": "load"}),
        );
        assert!(text.ends_with("3| }"), "{text}");
        std::fs::write(
            d.path().join("app/b.ts"),
            "export function build(\n  a: number,\n): number {\n  return a;\n}\n",
        )
        .unwrap();
        let (_, text) = call(
            &mut s,
            "codeguard_read_symbol",
            json!({"path": "app/b.ts", "name": "build"}),
        );
        assert!(
            text.contains("4|   return a;") && text.ends_with("5| }"),
            "{text}"
        );
        let (_, text) = call(
            &mut s,
            "codeguard_search",
            json!({"query": "return a", "path": "."}),
        );
        assert!(text.contains("app/b.ts:4"), "{text}");
        std::fs::write(d.path().join("app/big.rb"), "def x\n".repeat(300_000)).unwrap();
        let (err, text) = call(&mut s, "codeguard_outline", json!({"path": "app"}));
        assert!(!err && text.contains("bỏ qua 1 file"), "{text}");
        assert!(
            call(
                &mut s,
                "codeguard_read_symbol",
                json!({"path": "app/user.rb", "name": "zzz"})
            )
            .0
        );
        let (_, text) = call(&mut s, "codeguard_search", json!({"query": "def "}));
        assert!(text.contains("app/user.rb:2: def name"), "{text}");
        let (_, text) = call(
            &mut s,
            "codeguard_search",
            json!({"query": "def \\w+", "regex": true, "limit": 1}),
        );
        assert!(text.contains("còn kết quả khác"), "{text}");
        assert!(
            call(
                &mut s,
                "codeguard_search",
                json!({"query": "x", "limit": 0})
            )
            .0
        );
    }
}
