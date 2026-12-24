//! MCP server qua stdio (JSON-RPC 2.0, mỗi dòng một message).
//!
//! Hai nhóm tool:
//! - Guard: luật áp cho file, kiểm vi phạm mới, thêm luật từ lỗi review.
//! - Đọc tiết kiệm token: outline file, đọc đúng một hàm / class (AST tree-sitter nếu ngôn ngữ có
//!   grammar), chỗ dùng một tên theo AST, tìm chuỗi có giới hạn, để AI không phải đọc cả file lớn
//!   chỉ để tìm một đoạn.
//! - Tái sử dụng: tìm code có sẵn trong kho symbol (`aiguard_find_reuse`), ngữ cảnh + quy ước cho
//!   file sắp tạo (`aiguard_context`).

use crate::engine::{Engine, Source};
use crate::finding::Severity;
use crate::rule::Stage;
use crate::{ast, git, lang, promote, report};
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

/// Danh sách tool kèm `annotations` (MCP 2025-03-26) để client biết tool nào chỉ đọc.
fn tools() -> Value {
    let mut list = tool_defs();
    for t in list.as_array_mut().into_iter().flatten() {
        let name = t["name"].as_str().unwrap_or_default();
        t["annotations"] = annotations(name);
    }
    list
}

/// Chỉ `aiguard_promote_rule` ghi file (promoted.yml). Các tool khác chỉ đọc repo; cache kho symbol
/// trong `.git` không đổi gì người dùng thấy. Không tool nào gọi ra ngoài máy.
fn annotations(name: &str) -> Value {
    let title = name.trim_start_matches("aiguard_").replace('_', " ");
    if name == "aiguard_promote_rule" {
        json!({"title": title, "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false})
    } else {
        json!({"title": title, "readOnlyHint": true, "openWorldHint": false})
    }
}

fn tool_defs() -> Value {
    json!([
        {
            "name": "aiguard_rules",
            "description": "Liệt kê luật aiguard áp cho một file (hoặc một ngôn ngữ). Gọi TRƯỚC khi viết code để biết điều cấm và cách viết đúng.",
            "inputSchema": {"type": "object", "properties": {
                "path": {"type": "string", "description": "Đường dẫn file sắp sửa/tạo (tương đối từ gốc repo hoặc tuyệt đối)."},
                "language": {"type": "string", "description": "Id ngôn ngữ (ruby, typescript, python...) nếu chưa có file."},
                "full": {"type": "boolean", "description": "Gửi lại đủ nội dung cả luật đã gửi trước trong phiên (subagent, sau khi hội thoại được tóm tắt)."}
            }}
        },
        {
            "name": "aiguard_check_file",
            "description": "Kiểm tra một file: trả về vi phạm MỚI so với HEAD (nợ cũ không tính).",
            "inputSchema": {"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}}}
        },
        {
            "name": "aiguard_check_changes",
            "description": "Kiểm tra mọi file đã đổi so với HEAD. Gọi trước khi báo hoàn thành.",
            "inputSchema": {"type": "object", "properties": {
                "repo": {"type": "string", "description": "Một đường dẫn nằm trong repo cần kiểm (tuyệt đối, hoặc tương đối từ thư mục Claude chạy). Bỏ trống: repo nơi Claude chạy."}
            }}
        },
        {
            "name": "aiguard_review",
            "description": "Câu hỏi review theo vùng rủi ro mà diff chạm tới (endpoint, code dùng chung, migration, fallback, gọi ngoài, cache, test, lockfile, hạ tầng). Dùng trước khi báo hoàn thành và khi review PR (truyền base, ví dụ origin/main).",
            "inputSchema": {"type": "object", "properties": {
                "base": {"type": "string", "description": "Ref gốc để so như diff của PR. Bỏ trống: working tree so với HEAD."},
                "repo": {"type": "string", "description": "Một đường dẫn nằm trong repo cần kiểm (tuyệt đối, hoặc tương đối từ thư mục Claude chạy). Bỏ trống: repo nơi Claude chạy."}
            }}
        },
        {
            "name": "aiguard_outline",
            "description": "Mục lục của file hoặc thư mục: các dòng khai báo class / module / hàm kèm số dòng. Dùng thay cho đọc cả file để tìm chỗ cần sửa.",
            "inputSchema": {"type": "object", "required": ["path"], "properties": {
                "path": {"type": "string", "description": "File hoặc thư mục (thư mục: quét đệ quy, tối đa 400 dòng kết quả)."},
                "rev": {"type": "string", "description": "Đọc ở commit này (branch, tag, sha, `pr-123` đã fetch, `origin/main`) thay cho working tree; không cần checkout. Dùng khi review PR."}
            }}
        },
        {
            "name": "aiguard_read_symbol",
            "description": "Đọc đúng thân một hàm / class / module theo tên (kèm số dòng), không đọc cả file.",
            "inputSchema": {"type": "object", "required": ["path", "name"], "properties": {
                "path": {"type": "string"},
                "name": {"type": "string", "description": "Tên như trong outline, ví dụ `perform`, `self.call`, `UserService`."},
                "rev": {"type": "string", "description": "Đọc ở commit này (branch, tag, sha, `pr-123` đã fetch, `origin/main`) thay cho working tree; không cần checkout. Dùng khi review PR."}
            }}
        },
        {
            "name": "aiguard_search",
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
            "name": "aiguard_references",
            "description": "Mọi chỗ dùng một tên (class, hàm, method, hằng, biến) trong repo theo AST: chỉ tính định danh trong code, không tính comment / chuỗi; chỗ định nghĩa xếp trước, đánh dấu [def]; mỗi chỗ dùng ghi kèm hàm / method chứa nó ([trong X]). Gọi TRƯỚC khi đổi tên, đổi chữ ký / tham số, xoá hay đổi hành vi một hàm để sửa đủ mọi chỗ gọi.",
            "inputSchema": {"type": "object", "required": ["symbol"], "properties": {
                "symbol": {"type": "string", "description": "Tên cần tìm, ví dụ `find_user`, `UserService`, `User.find` (lấy đoạn cuối), `$total`."},
                "path": {"type": "string", "description": "Chỉ tìm trong thư mục / file này."},
                "limit": {"type": "integer", "description": "Số dòng kết quả tối đa (mặc định 60, tối đa 400)."},
                "rev": {"type": "string", "description": "Đọc ở commit này (branch, tag, sha, `pr-123` đã fetch, `origin/main`) thay cho working tree; không cần checkout. Dùng khi review PR."},
                "repo": {"type": "string", "description": "Một đường dẫn nằm trong repo cần kiểm (tuyệt đối, hoặc tương đối từ thư mục Claude chạy). Bỏ trống: repo nơi Claude chạy."}
            }}
        },
        {
            "name": "aiguard_find_reuse",
            "description": "Tìm code CÓ SẴN để dùng lại (component, composable / hook, service, helper, hàm, class, enum, hằng) trong kho symbol của repo (AST, cache theo file). Gọi TRƯỚC khi viết một helper / component / hàm / class mới. Khớp tên, đầu tên, từng từ trong tên (camelCase / snake_case: `permission` khớp `usePermission`, `PermissionGuard`, `check_permission`), rồi chữ ký / doc comment; ưu tiên reuse_roots, file không phải test.",
            "inputSchema": {"type": "object", "required": ["query"], "properties": {
                "query": {"type": "string", "description": "Tên hoặc vài từ của thứ cần (tiếng Anh như trong code), ví dụ `permission`, `format date`, `UserCard`."},
                "kind": {"type": "string", "description": "Lọc theo loại (class, function, method, component, composable, const, enum, interface, module...) hoặc vai trò file (service, helper, store, util, model...)."},
                "path": {"type": "string", "description": "Chỉ tìm trong thư mục / file này."},
                "limit": {"type": "integer", "description": "Số kết quả tối đa (mặc định 15, tối đa 100)."},
                "repo": {"type": "string", "description": "Một đường dẫn nằm trong repo cần tìm (tuyệt đối, hoặc tương đối từ thư mục Claude chạy). Bỏ trống: repo nơi Claude chạy."}
            }}
        },
        {
            "name": "aiguard_context",
            "description": "Ngữ cảnh cho một file sắp TẠO hoặc sửa: ngôn ngữ / version của workspace, luật áp cho đường dẫn, câu hỏi review sẽ bị hỏi, file mẫu chuẩn (golden_examples), file cùng vai trò bên cạnh kèm mục lục, quy ước đặt tên (kiểu tên file, hậu tố class, chỗ đặt test) và code có sẵn liên quan tới tên file. Gọi TRƯỚC khi tạo file mới.",
            "inputSchema": {"type": "object", "required": ["path"], "properties": {
                "path": {"type": "string", "description": "File sắp tạo / sửa (tương đối từ thư mục Claude chạy hoặc tuyệt đối; chưa cần tồn tại)."},
                "sections": {"type": "array", "items": {"type": "string", "enum": ["rules", "review", "golden", "files", "reuse", "all"]}, "description": "Chỉ lấy các phần này (rules = luật, review = câu sẽ hỏi, golden = file mẫu chuẩn, files = file bên cạnh + quy ước tên / test, reuse = code có sẵn). Bỏ trống: tất cả. Gọi lại cho cùng file thì chỉ xin phần còn cần."},
                "repo": {"type": "string", "description": "Bỏ trống: repo chứa `path`."}
            }}
        },
        complexity_tool(),
        promote_tool(),
    ])
}

/// Mô tả tool `aiguard_promote_rule` (tách khỏi `tools` cho gọn).
fn promote_tool() -> Value {
    json!({
        "name": "aiguard_promote_rule",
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
    })
}

/// Mô tả tool `aiguard_complexity` (tách khỏi `tools` cho gọn).
fn complexity_tool() -> Value {
    json!({
        "name": "aiguard_complexity",
        "description": "Xếp hạng hàm / method phức tạp nhất theo AST: độ phức tạp vòng (cc), độ lồng if / loop, số dòng, số tham số, đánh dấu cái vượt ngưỡng. Dùng để biết hàm nào cần tách trước khi sửa thêm vào; không tính file test.",
        "inputSchema": {"type": "object", "properties": {
            "path": {"type": "string", "description": "Chỉ trong thư mục / file này. Bỏ trống: cả repo."},
            "top": {"type": "integer", "description": "Số hàm trả về (mặc định 20, tối đa 400)."},
            "min_cc": {"type": "integer", "description": "Chỉ hàm có cc từ mức này (mặc định 10)."},
            "repo": {"type": "string", "description": "Một đường dẫn nằm trong repo cần kiểm (tuyệt đối, hoặc tương đối từ thư mục Claude chạy). Bỏ trống: repo nơi Claude chạy."}
        }}
    })
}

fn str_arg(a: &Value, key: &str) -> Result<Option<String>> {
    match a.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => bail!("`{key}` phải là chuỗi"),
    }
}

fn bool_arg(a: &Value, key: &str) -> Result<bool> {
    match a.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => bail!("`{key}` phải là true/false"),
    }
}

fn required(a: &Value, key: &str) -> Result<String> {
    str_arg(a, key)?
        .filter(|s| !s.is_empty())
        .with_context(|| format!("thiếu `{key}`"))
}

/// `limit` của tool đọc: 1..MAX_LINES, bỏ trống thì `default`.
fn limit_arg(a: &Value, default: usize) -> Result<usize> {
    num_arg(a, "limit", default, MAX_LINES)
}

/// Tham số số nguyên 1..`max`, bỏ trống thì `default`.
fn num_arg(a: &Value, key: &str, default: usize, max: usize) -> Result<usize> {
    match a.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            Ok(v.as_u64()
                .filter(|n| (1..=max as u64).contains(n))
                .with_context(|| format!("`{key}` phải là số 1..{max}"))? as usize)
        }
    }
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
    let home = crate::config::config_home(root);
    let cfg = home.join(crate::config::CONFIG_FILE);
    let mut out = vec![(cfg.clone(), mtime(&cfg)?)];
    let rules_dir = match crate::config::Config::load(root) {
        Ok(c) => home.join(c.rules_dir),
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
    /// Kho symbol theo từng repo, giữ trong bộ nhớ giữa các lần gọi (làm mới theo mtime file).
    registries: HashMap<PathBuf, crate::reuse::Registry>,
    /// Id luật `aiguard_rules` đã gửi trong phiên (theo repo): lần gọi sau chỉ gửi luật mới.
    sent_rules: HashMap<PathBuf, std::collections::HashSet<String>>,
}

impl Server {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            cache: HashMap::new(),
            registries: HashMap::new(),
            sent_rules: HashMap::new(),
        }
    }

    /// Repo chứa đường dẫn mà tool nhắc tới (`path`, hoặc `repo` cho tool không có `path`);
    /// không nhắc tới đường dẫn nào thì là thư mục Claude chạy.
    fn root_for(&self, a: &Value) -> Result<PathBuf> {
        let base = self.base_for(a)?;
        let raw = match str_arg(a, "path")? {
            Some(p) if !p.is_empty() => p,
            _ => match str_arg(a, "repo")? {
                Some(p) if !p.is_empty() => p,
                _ => return Ok(self.root.clone()),
            },
        };
        let raw = crate::engine::expand_home(&raw);
        let abs = crate::engine::resolve(&base.join(raw));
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

    /// Thư mục để tính `path` tương đối: thư mục Claude chạy; có `repo` mà `path` không có ở thư mục
    /// Claude chạy thì tính từ gốc repo đó (`repo: ~/w/usedcar`, `path: app/models`).
    fn base_for(&self, a: &Value) -> Result<PathBuf> {
        let (Some(path), Some(repo)) = (str_arg(a, "path")?, str_arg(a, "repo")?) else {
            return Ok(self.root.clone());
        };
        let path = crate::engine::expand_home(&path);
        if path.is_empty()
            || repo.is_empty()
            || Path::new(&path).is_absolute()
            || self.root.join(&path).exists()
        {
            return Ok(self.root.clone());
        }
        let repo = crate::engine::resolve(&self.root.join(crate::engine::expand_home(&repo)));
        let dir = if repo.is_dir() {
            repo.as_path()
        } else {
            repo.parent().unwrap_or(&repo)
        };
        Ok(git::toplevel(dir)?.unwrap_or_else(|| self.root.clone()))
    }

    /// Engine của repo, nạp lại khi cấu hình / luật dự án đổi. Hàm tự do (không mượn cả `self`) để
    /// dùng song song với `registries`.
    fn engine<'c>(
        cache: &'c mut HashMap<PathBuf, (Stamp, Engine)>,
        root: &Path,
    ) -> Result<&'c Engine> {
        let now = stamp(root)?;
        if cache.get(root).is_none_or(|(s, _)| *s != now) {
            let engine = Engine::load(root)?;
            cache.insert(root.to_path_buf(), (now, engine));
        }
        Ok(&cache[root].1)
    }

    fn call_tool(&mut self, name: &str, a: &Value) -> Result<String> {
        let root = self.root_for(a)?;
        if matches!(name, "aiguard_check_changes" | "aiguard_review")
            && git::toplevel(&root)?.is_none()
        {
            bail!(
                "{} không phải repo git: truyền `repo` là một đường dẫn trong repo cần kiểm",
                root.display()
            );
        }
        // Đường dẫn tương đối tính từ thư mục Claude chạy (hoặc gốc `repo`, xem `base_for`).
        let base = self.base_for(a)?;
        let engine = Self::engine(&mut self.cache, &root)?;
        let registries = &mut self.registries;
        let sent_rules = &mut self.sent_rules;
        let rel_of = |key: &str| -> Result<String> {
            let p = required(a, key)?;
            let abs = base.join(crate::engine::expand_home(&p));
            engine
                .relative(&abs.to_string_lossy())
                .with_context(|| format!("`{p}` nằm ngoài repo {}", engine.root.display()))
        };
        // `path` tuỳ chọn (phạm vi tìm / file): `None` = không truyền.
        let scope = || -> Result<Option<String>> {
            match str_arg(a, "path")? {
                Some(_) => Ok(Some(rel_of("path")?)),
                None => Ok(None),
            }
        };
        match name {
            "aiguard_rules" => {
                let rel = scope()?;
                let language = match (&rel, str_arg(a, "language")?) {
                    (Some(r), _) => lang::detect(r),
                    (None, Some(id)) => Some(
                        lang::by_id(&id).with_context(|| format!("không biết ngôn ngữ `{id}`"))?,
                    ),
                    (None, None) => None,
                };
                let sent = sent_rules.entry(engine.root.clone()).or_default();
                if bool_arg(a, "full")? {
                    sent.clear();
                }
                Ok(rules_text(engine, rel.as_deref(), language, sent))
            }
            "aiguard_check_file" => {
                let rel = rel_of("path")?;
                let Source::Text(text) = engine.read_source(&rel)? else {
                    bail!(
                        "`{rel}` không tồn tại, quá lớn, hoặc không phải file nguồn aiguard quét"
                    );
                };
                let prev = engine.head_content(&rel)?;
                let new = engine.file_findings(&rel, &text, prev.as_deref(), Stage::Session)?;
                Ok(if new.is_empty() {
                    format!("`{rel}`: không có vi phạm mới.")
                } else {
                    report::for_agent(&new)
                })
            }
            "aiguard_check_changes" => {
                let new = engine.check_changed(Stage::Session)?;
                Ok(if new.is_empty() {
                    "Không có vi phạm mới trong các file đã đổi.".into()
                } else {
                    report::for_agent(&new)
                })
            }
            "aiguard_review" => {
                let base = str_arg(a, "base")?;
                let text = crate::review_text(engine, base.as_deref())?;
                // So với HEAD là đúng phạm vi hook Stop hỏi: nhớ lại để Stop không hỏi lặp.
                if base.is_none() {
                    let hits = engine.review_hits(&engine.review_changes_worktree()?);
                    crate::hook::remember_review_asked(&engine.root, &hits)?;
                }
                Ok(text)
            }
            "aiguard_outline" => {
                let tree = Tree::new(engine, str_arg(a, "rev")?)?;
                outline(&tree, &rel_of("path")?)
            }
            "aiguard_read_symbol" => {
                let tree = Tree::new(engine, str_arg(a, "rev")?)?;
                read_symbol(&tree, &rel_of("path")?, &required(a, "name")?)
            }
            "aiguard_search" => {
                let scope = scope()?;
                let limit = limit_arg(a, 50)?;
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
            "aiguard_references" => references_text(
                engine,
                &required(a, "symbol")?,
                scope()?.as_deref(),
                limit_arg(a, 60)?,
                str_arg(a, "rev")?,
            ),
            "aiguard_complexity" => crate::quality::complexity::ranking(
                engine,
                scope()?.as_deref(),
                num_arg(a, "top", 20, MAX_LINES)?,
                num_arg(a, "min_cc", 10, 1000)?,
            ),
            "aiguard_find_reuse" => {
                let scope = scope()?;
                let limit = match a.get("limit") {
                    None | Some(Value::Null) => 15,
                    Some(v) => v
                        .as_u64()
                        .filter(|n| (1..=crate::reuse::MAX_LIMIT as u64).contains(n))
                        .with_context(|| {
                            format!("`limit` phải là số 1..{}", crate::reuse::MAX_LIMIT)
                        })? as usize,
                };
                let query = required(a, "query")?;
                let kind = str_arg(a, "kind")?.filter(|k| !k.is_empty());
                crate::reuse::find_reuse_text(
                    engine,
                    registry(registries, engine)?,
                    &crate::reuse::Query {
                        text: &query,
                        kind: kind.as_deref(),
                        scope: scope.as_deref(),
                        limit,
                        exclude: None,
                        strong: false,
                    },
                )
            }
            "aiguard_context" => {
                let rel = rel_of("path")?;
                let names: Vec<String> = match a.get("sections") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(Value::Array(v)) => v
                        .iter()
                        .map(|x| {
                            x.as_str()
                                .map(str::to_string)
                                .context("`sections` phải là mảng chuỗi")
                        })
                        .collect::<Result<_>>()?,
                    Some(_) => bail!("`sections` phải là mảng chuỗi"),
                };
                let want = crate::context::Sections::parse(&names)?;
                crate::context::context_text(engine, registry(registries, engine)?, &rel, want)
            }
            "aiguard_promote_rule" => {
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
                    "serverInfo": {"name": "aiguard", "version": env!("CARGO_PKG_VERSION")},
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

/// Luật áp cho file `rel` (hoặc ngôn ngữ `language` khi chưa có file).
pub(crate) fn applicable_rules<'e>(
    engine: &'e Engine,
    rel: Option<&str>,
    language: Option<&lang::Language>,
) -> Vec<&'e crate::rule::Rule> {
    engine
        .active_rules(rel.unwrap_or(""))
        .into_iter()
        .filter(|r| match (language, rel) {
            (Some(l), Some(p)) => r.applies_to(p, l, l.is_test_file(p), Stage::Session),
            (Some(l), None) => r
                .def
                .languages
                .iter()
                .any(|x| x == l.id || (x == "*" && l.id != "text")),
            (None, _) => true,
        })
        .collect()
}

/// Một dòng mô tả luật: mức, id, thông báo, cách đúng.
pub(crate) fn rule_line(r: &crate::rule::Rule) -> String {
    let sev = if r.def.severity == Severity::Error {
        "error"
    } else {
        "warning"
    };
    let mut out = format!("- [{sev}] {}: {}", r.def.id, r.def.message);
    if let Some(fix) = &r.def.fix {
        out += &format!(" Cách đúng: {fix}");
    }
    out
}

/// Kho symbol của repo (tạo khi gọi lần đầu, giữ trong bộ nhớ của server).
fn registry<'r>(
    regs: &'r mut HashMap<PathBuf, crate::reuse::Registry>,
    engine: &Engine,
) -> Result<&'r mut crate::reuse::Registry> {
    Ok(match regs.entry(engine.root.clone()) {
        std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
        std::collections::hash_map::Entry::Vacant(e) => {
            e.insert(crate::reuse::Registry::open(engine)?)
        }
    })
}

/// Luật áp cho file / ngôn ngữ. Luật đã gửi trong phiên (`sent`) chỉ nhắc id, không gửi lại nội
/// dung: mỗi lần gửi đủ tốn vài nghìn token mà AI hay gọi cho từng file.
fn rules_text(
    engine: &Engine,
    rel: Option<&str>,
    language: Option<&lang::Language>,
    sent: &mut std::collections::HashSet<String>,
) -> String {
    let rules = applicable_rules(engine, rel, language);
    if rules.is_empty() {
        return "Không có luật nào áp dụng.".into();
    }
    let mut out = String::new();
    let mut old = Vec::new();
    for r in rules {
        if sent.insert(r.def.id.clone()) {
            out += &rule_line(r);
            out.push('\n');
        } else {
            old.push(r.def.id.as_str());
        }
    }
    if !old.is_empty() {
        if out.is_empty() {
            out += "Không có luật mới. ";
        }
        out += &format!(
            "{} luật đã gửi ở lần gọi trước trong phiên vẫn áp dụng: {}. Không còn thấy nội dung các luật đó (subagent, hội thoại đã tóm tắt) thì gọi lại với `full: true`.\n",
            old.len(),
            old.join(", ")
        );
    }
    out
}

/// Nơi đọc code: working tree, hoặc một commit (`rev`) qua git, không cần checkout.
struct Tree<'a> {
    engine: &'a Engine,
    /// Sha của commit; `None` = working tree.
    rev: Option<String>,
}

impl<'a> Tree<'a> {
    fn new(engine: &'a Engine, rev: Option<String>) -> Result<Self> {
        let rev = match rev.filter(|r| !r.is_empty()) {
            Some(r) => Some(crate::git::verify_commit(&engine.root, &r)?),
            None => None,
        };
        Ok(Self { engine, rev })
    }

    /// Mọi file đọc được (bỏ `ignore` của cấu hình).
    fn files(&self) -> Result<Vec<String>> {
        match &self.rev {
            None => self.engine.all_files(),
            Some(sha) => Ok(crate::git::tree_files(&self.engine.root, sha)?
                .into_iter()
                .filter(|f| !self.engine.is_ignored(f))
                .collect()),
        }
    }

    fn is_dir(&self, rel: &str) -> Result<bool> {
        match &self.rev {
            None => Ok(self.engine.root.join(rel).is_dir()),
            Some(_) => {
                let prefix = format!("{}/", rel.trim_end_matches('/'));
                Ok(rel.is_empty() || self.files()?.iter().any(|f| f.starts_with(&prefix)))
            }
        }
    }

    /// Nội dung nhiều file; `None` = không đọc (không có / quá lớn / không phải file nguồn).
    fn texts(&self, rels: &[String]) -> Result<Vec<Option<String>>> {
        match &self.rev {
            None => rels
                .iter()
                .map(|r| {
                    Ok(match self.engine.read_source(r)? {
                        Source::Text(t) => Some(t),
                        _ => None,
                    })
                })
                .collect(),
            Some(sha) => {
                let specs: Vec<String> = rels.iter().map(|r| format!("{sha}:{r}")).collect();
                let max = self.engine.cfg.max_file_bytes as usize;
                Ok(crate::git::blobs(&self.engine.root, &specs)?
                    .into_iter()
                    .map(|b| {
                        b.filter(|b| b.len() <= max && !b.contains(&0))
                            .map(crate::engine::decode)
                    })
                    .collect())
            }
        }
    }

    /// Nội dung một file; không đọc được thì lỗi rõ.
    fn text(&self, rel: &str) -> Result<String> {
        match &self.rev {
            None => source_text(self.engine, rel),
            Some(sha) => self
                .texts(&[rel.to_string()])?
                .pop()
                .flatten()
                .with_context(|| {
                    format!(
                        "`{rel}` không có ở commit {} (hoặc lớn hơn max_file_bytes / nhị phân)",
                        &sha[..sha.len().min(10)]
                    )
                }),
        }
    }
}

fn source_text(engine: &Engine, rel: &str) -> Result<String> {
    match engine.read_source(rel)? {
        Source::Text(t) => Ok(t),
        Source::Missing => bail!("`{rel}` không tồn tại"),
        Source::TooLarge => bail!("`{rel}` lớn hơn max_file_bytes"),
        Source::Unsupported => bail!("`{rel}` không phải file nguồn aiguard nhận diện"),
    }
}

/// Một khai báo cho outline / read_symbol: dòng của tên, khoảng dòng của khối (tính từ 1).
struct Decl {
    line: usize,
    signature: String,
    start: usize,
    end: usize,
    /// Khớp tên người dùng đưa vào `read_symbol`.
    matches: Box<dyn Fn(&str) -> bool>,
}

/// Khai báo của một file. Ngôn ngữ có grammar tree-sitter thì dùng AST (kết quả của tree-sitter là
/// cuối cùng, không đổi sang regex khi file có lỗi cú pháp: tree-sitter vẫn trả cây cho phần đúng).
/// Ngôn ngữ chưa có grammar (C#, Java, shell...) thì dùng regex dòng khai báo của bảng ngôn ngữ và
/// đoán cuối khối theo thụt lề.
fn declarations(rel: &str, text: &str) -> Result<Vec<Decl>> {
    if let Some(found) = ast::symbols(rel, text) {
        return Ok(found
            .with_context(|| format!("parse `{rel}`"))?
            .into_iter()
            .map(|s| Decl {
                line: s.line,
                signature: s.signature.clone(),
                start: s.start_line,
                end: s.end_line,
                matches: Box::new(move |q| s.matches(q)),
            })
            .collect());
    }
    let language =
        lang::detect(rel).with_context(|| format!("không nhận diện được ngôn ngữ của `{rel}`"))?;
    let re = language
        .symbol_re()
        .with_context(|| format!("ngôn ngữ `{}` chưa hỗ trợ outline", language.id))?;
    let lines: Vec<&str> = text.lines().collect();
    Ok(lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| {
            let name = re.captures(l)?["name"].to_string();
            Some(Decl {
                line: i + 1,
                signature: l.trim_end().to_string(),
                start: i + 1,
                end: block_end(&lines, i) + 1,
                matches: Box::new(move |q| name == q || name.rsplit([':', '.']).next() == Some(q)),
            })
        })
        .collect())
}

/// File có outline: có grammar AST hoặc có regex dòng khai báo.
fn has_outline(rel: &str) -> bool {
    ast::has_grammar(rel) || lang::detect(rel).is_some_and(|l| l.symbol_re().is_some())
}

fn outline(tree: &Tree, rel: &str) -> Result<String> {
    let files: Vec<String> = if tree.is_dir(rel)? {
        let prefix = format!("{}/", rel.trim_end_matches('/'));
        tree.files()?
            .into_iter()
            .filter(|f| rel.is_empty() || f.starts_with(&prefix))
            .filter(|f| has_outline(f))
            .collect()
    } else {
        vec![rel.to_string()]
    };
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    let texts = if files.len() > 1 {
        tree.texts(&files)?
    } else {
        Vec::new()
    };
    for (i, f) in files.iter().enumerate() {
        // Thư mục: bỏ qua file quá lớn / không đọc được và ghi chú; một file thì báo lỗi rõ.
        let text = if files.len() > 1 {
            match texts.get(i).cloned().flatten() {
                Some(t) => t,
                None => {
                    skipped.push(f.as_str());
                    continue;
                }
            }
        } else {
            tree.text(f)?
        };
        let decls = declarations(f, &text)?;
        if files.len() > 1 {
            out.push(format!("## {f}"));
        }
        let mut last = 0;
        for d in decls {
            // Hai khai báo trên cùng một dòng (`impl X { fn a() {} }`) chỉ in dòng đó một lần.
            if d.line != last {
                out.push(format!("{}: {}", d.line, d.signature));
                last = d.line;
            }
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

/// Dòng cuối của khối bắt đầu ở `start` (chỉ cho ngôn ngữ chưa có grammar): dòng không rỗng đầu
/// tiên thụt lề bằng hoặc ít hơn, tính cả dòng đóng (`end`, `}`) nếu có.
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

fn read_symbol(tree: &Tree, rel: &str, name: &str) -> Result<String> {
    let text = tree.text(rel)?;
    let lines: Vec<&str> = text.lines().collect();
    let found: Vec<Decl> = declarations(rel, &text)?
        .into_iter()
        .filter(|d| (d.matches)(name))
        .collect();
    if found.is_empty() {
        bail!("không thấy `{name}` trong `{rel}`; gọi aiguard_outline để xem tên đúng");
    }
    let mut out = Vec::new();
    for d in found.into_iter().take(5) {
        let start = d.start - 1;
        let end = (d.end - 1).min(start + MAX_LINES - 1);
        out.push(format!("## {rel}:{}-{}", start + 1, end + 1));
        for (i, l) in lines.iter().enumerate().take(end + 1).skip(start) {
            out.push(format!("{}| {l}", i + 1));
        }
    }
    Ok(out.join("\n"))
}

/// Chỗ dùng một tên trong repo (AST: không tính comment / chuỗi), chỗ định nghĩa xếp trước.
pub fn references_text(
    engine: &Engine,
    symbol: &str,
    scope: Option<&str>,
    limit: usize,
    rev: Option<String>,
) -> Result<String> {
    let name = ast::ident_of(symbol)?;
    let tree = Tree::new(engine, rev)?;
    let grammars = ast::grammar_ids();
    if grammars.is_empty() {
        bail!(
            "bản build này không có grammar AST nào (build không bật module ngôn ngữ): dùng aiguard_search"
        );
    }
    let opts = ast::RefOptions {
        max_file_bytes: engine.cfg.max_file_bytes,
        limit,
    };
    let refs = match &tree.rev {
        None => ast::references(&engine.root, &in_scope(tree.files()?, scope), name, &opts)?,
        Some(sha) => {
            // Ở một commit: `git grep` lọc file có chứa tên, rồi đọc một lần các blob đó.
            let all = in_scope(tree.files()?, scope);
            let known: std::collections::HashSet<&String> = all.iter().collect();
            let candidates: Vec<String> = crate::git::grep_files(&engine.root, sha, name)?
                .into_iter()
                .filter(|f| known.contains(f))
                .collect();
            let blobs: std::collections::HashMap<String, Option<String>> = candidates
                .iter()
                .cloned()
                .zip(tree.texts(&candidates)?)
                .collect();
            let load = |f: &str| -> Result<Option<Vec<u8>>> {
                Ok(blobs.get(f).cloned().flatten().map(String::into_bytes))
            };
            let mut r = ast::references_with(&candidates, name, &opts, &load)?;
            r.scanned = all.iter().filter(|f| ast::has_grammar(f)).count();
            r
        }
    };
    let mut out = Vec::new();
    if refs.total == 0 {
        out.push(format!(
            "Không thấy `{name}` trong {} file có grammar ({}); comment và chuỗi không tính. Tìm theo chữ: aiguard_search.",
            refs.scanned,
            grammars.join(", ")
        ));
    } else {
        out.push(format!(
            "`{name}`: {} dòng trong {} file ({} chỗ định nghĩa, đánh dấu [def]). Comment và chuỗi không tính.",
            refs.total, refs.files, refs.definitions
        ));
        for h in &refs.hits {
            let mark = match (&h.enclosing, h.definition) {
                (_, true) => "[def] ".to_string(),
                (Some(e), false) => format!("[trong {e}] "),
                (None, false) => String::new(),
            };
            out.push(format!("{}:{}: {mark}{}", h.file, h.line, h.text));
        }
        if refs.total > refs.hits.len() {
            out.push(format!(
                "... còn {} dòng khác (đang giới hạn {limit}); thu hẹp `path`.",
                refs.total - refs.hits.len()
            ));
        }
    }
    if !refs.too_large.is_empty() {
        out.push(format!(
            "(bỏ qua {} file lớn hơn max_file_bytes: {})",
            refs.too_large.len(),
            refs.too_large.join(", ")
        ));
    }
    Ok(out.join("\n"))
}

/// Lọc file theo phạm vi (file hoặc thư mục, tương đối từ gốc repo); rỗng / `None` = cả repo.
fn in_scope(files: Vec<String>, scope: Option<&str>) -> Vec<String> {
    let Some(s) = scope.filter(|s| !s.is_empty()) else {
        return files;
    };
    let prefix = format!("{}/", s.trim_end_matches('/'));
    files
        .into_iter()
        .filter(|f| f == s || f.starts_with(&prefix))
        .collect()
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
    let mut out = Vec::new();
    let mut more = false;
    'files: for f in in_scope(engine.all_files()?, scope) {
        // File quá lớn / nhị phân: bỏ qua.
        let Some(text) = engine.read_text(&f)? else {
            continue;
        };
        for (i, l) in text.lines().enumerate() {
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
                .contains("aiguard_rules")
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
        assert!(names.contains(&"aiguard_outline") && names.contains(&"aiguard_promote_rule"));
        // Mọi tool có annotations; chỉ promote_rule là tool ghi.
        for t in list["result"]["tools"].as_array().unwrap() {
            let ro = t["annotations"]["readOnlyHint"].as_bool().unwrap();
            assert_eq!(ro, t["name"] != "aiguard_promote_rule", "{t}");
            assert_eq!(t["annotations"]["openWorldHint"], false);
        }
        let unknown = s
            .handle(&json!({"jsonrpc": "2.0", "id": 3, "method": "x/y"}))
            .unwrap();
        assert_eq!(unknown["error"]["code"], -32601);
        let (_, text) = call(&mut s, "aiguard_rules", json!({"path": "spec/a_spec.rb"}));
        assert!(text.contains("ruby.test.focused") && !text.contains("js.console"));
        // Lần gọi sau trong phiên: luật đã gửi chỉ nhắc id; `full: true` gửi lại đủ.
        let (_, again) = call(&mut s, "aiguard_rules", json!({"path": "spec/b_spec.rb"}));
        assert!(
            again.starts_with("Không có luật mới.") && again.contains("ruby.test.focused"),
            "{again}"
        );
        assert!(again.len() * 3 < text.len(), "{again}");
        let (_, full) = call(
            &mut s,
            "aiguard_rules",
            json!({"path": "spec/b_spec.rb", "full": true}),
        );
        assert_eq!(full, text);
        assert!(
            call(
                &mut s,
                "aiguard_rules",
                json!({"path": "spec/b_spec.rb", "full": "yes"})
            )
            .0
        );
        assert!(call(&mut s, "aiguard_rules", json!({"path": "/etc/passwd"})).0);
        assert!(call(&mut s, "aiguard_check_file", json!({})).0);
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
            call(&mut s, "aiguard_check_file", json!({"path": "a.rb"})),
            (false, "`a.rb`: không có vi phạm mới.".into())
        );
        std::fs::write(d.path().join("a.rb"), "x = g rescue nil\nbinding.pry\n").unwrap();
        let (err, text) = call(&mut s, "aiguard_check_file", json!({"path": "a.rb"}));
        assert!(
            !err && text.contains("ruby.debugger") && !text.contains("rescue-nil"),
            "{text}"
        );
        let (_, text) = call(&mut s, "aiguard_check_changes", json!({}));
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
            std::fs::write(r.join(".aiguard.yml"), cfg).unwrap();
            std::fs::write(r.join("x.rb"), "class X\n  def go\n  end\nend\n").unwrap();
            git(&r, &["add", "."]);
            git(&r, &["commit", "-qm", "i"]);
            std::fs::write(r.join("x.rb"), "binding.pry\n").unwrap();
        }
        let mut s = Server::new(parent.path());
        let (err, text) = call(&mut s, "aiguard_check_file", json!({"path": "a/x.rb"}));
        assert!(!err && text.contains("ruby.debugger"), "{text}");
        // Repo b tắt luật đó: cấu hình của đúng repo được dùng.
        let (err, text) = call(&mut s, "aiguard_check_file", json!({"path": "b/x.rb"}));
        assert!(!err && !text.contains("ruby.debugger"), "{text}");
        let abs = parent.path().join("a").to_string_lossy().into_owned();
        let (err, text) = call(&mut s, "aiguard_check_changes", json!({"repo": abs}));
        assert!(!err && text.contains("ruby.debugger"), "{text}");
        // File sắp tạo (chưa có) vẫn tìm được repo theo thư mục cha.
        let (err, text) = call(&mut s, "aiguard_rules", json!({"path": "a/app/new.rb"}));
        assert!(!err && text.contains("ruby."), "{text}");
        // `path` tương đối từ gốc `repo` khi thư mục Claude chạy không có nó.
        let (err, text) = call(
            &mut s,
            "aiguard_complexity",
            json!({"repo": abs, "path": "x.rb", "min_cc": 1}),
        );
        assert!(!err && text.contains("trong 1 file"), "{text}");
        let (err, text) = call(
            &mut s,
            "aiguard_complexity",
            json!({"repo": abs, "path": "khong_co"}),
        );
        assert!(err && text.contains("không có file code"), "{text}");
        // Ngoài mọi repo: báo lỗi, không đọc.
        assert!(call(&mut s, "aiguard_outline", json!({"path": "/etc/hosts"})).0);
    }

    #[test]
    fn promote_qua_mcp_chi_them_moi_va_cache_nap_lai() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Server::new(d.path());
        let args = json!({"id": "project.no-axios", "pattern": "axios\\.get", "message": "m", "bad_examples": ["axios.get(u)"], "dry_run": true});
        let (err, text) = call(&mut s, "aiguard_promote_rule", args.clone());
        assert!(!err && text.contains("\"saved_to\": null"), "{text}");
        let mut write = args.clone();
        write["dry_run"] = json!(false);
        assert!(!call(&mut s, "aiguard_promote_rule", write.clone()).0);
        // Luật mới có hiệu lực ngay ở lần gọi sau (cache nạp lại theo mtime).
        let (_, text) = call(&mut s, "aiguard_rules", json!({}));
        assert!(text.contains("project.no-axios"), "{text}");
        let (err, text) = call(&mut s, "aiguard_promote_rule", write);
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
        let (_, text) = call(&mut s, "aiguard_outline", json!({"path": "app/user.rb"}));
        assert_eq!(text, "1: class User\n2:   def name\n6:   def self.find(id)");
        let (_, text) = call(&mut s, "aiguard_outline", json!({"path": "app"}));
        assert!(
            text.contains("## app/a.js") && text.contains("1: export function load(x) {"),
            "{text}"
        );
        let (_, text) = call(
            &mut s,
            "aiguard_read_symbol",
            json!({"path": "app/user.rb", "name": "find"}),
        );
        assert_eq!(
            text,
            "## app/user.rb:6-8\n6|   def self.find(id)\n7|     new\n8|   end"
        );
        let (_, text) = call(
            &mut s,
            "aiguard_read_symbol",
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
            "aiguard_read_symbol",
            json!({"path": "app/b.ts", "name": "build"}),
        );
        assert!(
            text.contains("4|   return a;") && text.ends_with("5| }"),
            "{text}"
        );
        let (_, text) = call(
            &mut s,
            "aiguard_search",
            json!({"query": "return a", "path": "."}),
        );
        assert!(text.contains("app/b.ts:4"), "{text}");
        std::fs::write(d.path().join("app/big.rb"), "def x\n".repeat(300_000)).unwrap();
        let (err, text) = call(&mut s, "aiguard_outline", json!({"path": "app"}));
        assert!(!err && text.contains("bỏ qua 1 file"), "{text}");
        assert!(
            call(
                &mut s,
                "aiguard_read_symbol",
                json!({"path": "app/user.rb", "name": "zzz"})
            )
            .0
        );
        let (_, text) = call(&mut s, "aiguard_search", json!({"query": "def "}));
        assert!(text.contains("app/user.rb:2: def name"), "{text}");
        let (_, text) = call(
            &mut s,
            "aiguard_search",
            json!({"query": "def \\w+", "regex": true, "limit": 1}),
        );
        assert!(text.contains("còn kết quả khác"), "{text}");
        assert!(call(&mut s, "aiguard_search", json!({"query": "x", "limit": 0})).0);
    }

    #[test]
    #[cfg(feature = "ruby")]
    fn doc_o_mot_commit_khong_can_checkout() {
        let d = crate::git::testutil::repo();
        std::fs::create_dir_all(d.path().join("app")).unwrap();
        std::fs::write(
            d.path().join("app/a.rb"),
            "class A\n  def old_name\n    helper_x(1)\n  end\nend\n",
        )
        .unwrap();
        crate::git::testutil::git(d.path(), &["add", "."]);
        crate::git::testutil::git(d.path(), &["commit", "-qm", "a"]);
        crate::git::testutil::git(d.path(), &["branch", "pr-1"]);
        // Working tree đã khác commit `pr-1`.
        std::fs::write(
            d.path().join("app/a.rb"),
            "class A\n  def new_name\n  end\nend\n",
        )
        .unwrap();
        let mut s = Server::new(d.path());
        let (err, text) = call(
            &mut s,
            "aiguard_outline",
            json!({"path": "app", "rev": "pr-1"}),
        );
        assert!(
            !err && text.contains("old_name") && !text.contains("new_name"),
            "{text}"
        );
        let (err, text) = call(
            &mut s,
            "aiguard_read_symbol",
            json!({"path": "app/a.rb", "name": "old_name", "rev": "pr-1"}),
        );
        assert!(!err && text.contains("helper_x(1)"), "{text}");
        let (err, text) = call(
            &mut s,
            "aiguard_references",
            json!({"symbol": "helper_x", "rev": "pr-1"}),
        );
        assert!(
            !err && text.contains("app/a.rb:3: [trong A::old_name]"),
            "{text}"
        );
        let (err, text) = call(&mut s, "aiguard_references", json!({"symbol": "helper_x"}));
        assert!(!err && text.contains("Không thấy"), "{text}");
        let (err, text) = call(
            &mut s,
            "aiguard_outline",
            json!({"path": "app", "rev": "khong-co"}),
        );
        assert!(err && text.contains("không thấy commit"), "{text}");
        let (err, _) = call(
            &mut s,
            "aiguard_outline",
            json!({"path": "app", "rev": "--output=x"}),
        );
        assert!(err);
    }

    #[cfg(all(feature = "ruby", feature = "javascript"))]
    #[test]
    fn references_qua_mcp_dinh_nghia_truoc_va_loc_path() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("app/models")).unwrap();
        std::fs::create_dir_all(d.path().join("web")).unwrap();
        std::fs::write(
            d.path().join("app/models/user.rb"),
            "class User\n  # find_user trong comment\n  def self.find_user(id)\n    where(id: id).first\n  end\nend\n",
        )
        .unwrap();
        std::fs::write(
            d.path().join("app/a_controller.rb"),
            "class AController\n  def show\n    User.find_user(1)\n    log(\"find_user\")\n  end\nend\n",
        )
        .unwrap();
        std::fs::write(
            d.path().join("web/api.js"),
            "// find_user\nexport const load = () => api.find_user(1);\n",
        )
        .unwrap();
        std::fs::write(d.path().join("notes.md"), "find_user\n").unwrap();
        std::fs::write(d.path().join(".gitignore"), "tmp/\n").unwrap();
        std::fs::create_dir_all(d.path().join("tmp")).unwrap();
        std::fs::write(d.path().join("tmp/x.rb"), "find_user\n").unwrap();
        let mut s = Server::new(d.path());
        let (err, text) = call(
            &mut s,
            "aiguard_references",
            json!({"symbol": "User.find_user"}),
        );
        assert!(!err, "{text}");
        assert_eq!(
            text,
            "`find_user`: 3 dòng trong 3 file (1 chỗ định nghĩa, đánh dấu [def]). Comment và chuỗi không tính.\n\
             app/models/user.rb:3: [def] def self.find_user(id)\n\
             app/a_controller.rb:3: [trong AController::show] User.find_user(1)\n\
             web/api.js:2: [trong load] export const load = () => api.find_user(1);"
        );
        let (_, text) = call(
            &mut s,
            "aiguard_references",
            json!({"symbol": "find_user", "path": "app", "limit": 1}),
        );
        assert!(
            text.contains("app/models/user.rb:3: [def]")
                && !text.contains("web/api.js")
                && text.contains("còn 1 dòng khác"),
            "{text}"
        );
        let (err, text) = call(&mut s, "aiguard_references", json!({"symbol": "zzz"}));
        assert!(!err && text.starts_with("Không thấy `zzz`"), "{text}");
        assert!(call(&mut s, "aiguard_references", json!({"symbol": "a b"})).0);
        assert!(
            call(
                &mut s,
                "aiguard_references",
                json!({"symbol": "x", "limit": 401})
            )
            .0
        );
        assert!(call(&mut s, "aiguard_references", json!({})).0);
    }

    #[cfg(all(feature = "ruby", feature = "javascript"))]
    #[test]
    fn find_reuse_va_context_qua_mcp() {
        let d = repo();
        let w = |rel: &str, body: &str| {
            let p = d.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        w(
            "app/helpers/permission_helper.rb",
            "module PermissionHelper\n  # Kiểm tra quyền\n  def check_permission(user)\n  end\nend\n",
        );
        w(
            "web/src/composables/usePermission.ts",
            "export function usePermission() {}\n",
        );
        w(".aiguard.yml", "version: 1\nreuse_roots: [app/helpers]\n");
        let mut s = Server::new(d.path());
        let (err, text) = call(&mut s, "aiguard_find_reuse", json!({"query": "permission"}));
        assert!(!err, "{text}");
        assert!(
            text.contains("- module PermissionHelper [reuse] app/helpers/permission_helper.rb:1")
                && text
                    .contains("- composable usePermission web/src/composables/usePermission.ts:1")
                && text.contains("    doc: Kiểm tra quyền"),
            "{text}"
        );
        // Lần đầu dựng kho thì có ghi chú; lần sau trong cùng server không parse lại.
        assert!(text.contains("parse 2 file"), "{text}");
        let (_, text) = call(
            &mut s,
            "aiguard_find_reuse",
            json!({"query": "permission", "kind": "composable", "path": "web"}),
        );
        assert_eq!(
            text,
            "1 symbol khớp `permission` (trùng tên > đầu tên > từ trong tên > chữ ký / doc; [reuse] = trong reuse_roots). Dùng lại nếu hợp, đọc bằng aiguard_read_symbol trước khi viết mới:\n\
             - composable usePermission web/src/composables/usePermission.ts:1  export function usePermission() {}"
        );
        assert!(
            call(
                &mut s,
                "aiguard_find_reuse",
                json!({"query": "x", "limit": 101})
            )
            .0
        );
        assert!(call(&mut s, "aiguard_find_reuse", json!({})).0);
        let (err, text) = call(
            &mut s,
            "aiguard_context",
            json!({"path": "app/helpers/order_helper.rb"}),
        );
        assert!(!err, "{text}");
        assert!(
            text.starts_with("# `app/helpers/order_helper.rb` (file mới, vai trò helper)")
                && text.contains("File cùng thư mục (1): permission_helper.rb"),
            "{text}"
        );
        // Cấu hình trỏ tới thư mục không có: lỗi rõ, không trả kết quả thiếu.
        w(".aiguard.yml", "version: 1\nreuse_roots: [app/khong_co]\n");
        let (err, text) = call(&mut s, "aiguard_find_reuse", json!({"query": "permission"}));
        assert!(
            err && text.contains("reuse_roots: `app/khong_co`"),
            "{text}"
        );
        assert!(call(&mut s, "aiguard_context", json!({"path": "app/a.rb"})).0);
    }

    /// AST: khối đọc ra đúng kể cả khi thụt lề lệch (regex cũ cắt theo thụt lề).
    #[cfg(feature = "ruby")]
    #[test]
    fn read_symbol_theo_ast_khong_phu_thuoc_thut_le() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("a.rb"),
            "class A\ndef go\n  if x\n  end\n    y\nend\n\ndef other\nend\nend\n",
        )
        .unwrap();
        let mut s = Server::new(d.path());
        let (_, text) = call(
            &mut s,
            "aiguard_read_symbol",
            json!({"path": "a.rb", "name": "A.go"}),
        );
        assert_eq!(
            text,
            "## a.rb:2-6\n2| def go\n3|   if x\n4|   end\n5|     y\n6| end"
        );
    }
}
