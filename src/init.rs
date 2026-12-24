//! `aiguard init`: tạo cấu hình và cắm hook / MCP vào Claude Code (gộp, không ghi đè cấu hình cũ).

use crate::config::{CONFIG_FILE, Config};
use crate::engine::Engine;
use crate::{git, lang};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

const CONFIG_TEMPLATE: &str = r#"# Cấu hình aiguard. Bỏ trống mục nào thì dùng mặc định.
version: 1

# Module ngôn ngữ của dự án (luật chung universal luôn chạy). Có: {available}
languages: [{languages}]

# Version runtime / framework (init tự tìm từ file dự án; sửa tay nếu sai). Luật theo version dựa vào đây.
versions:{versions}
{workspaces}
{linters}
{reuse}
# Đổi mức luật: id hoặc tiền tố có `*` -> off | warning | error
# severity:
#   js.console: off
#   ruby.rails.*: warning

# Bỏ qua khi quét (ngoài .gitignore)
# ignore: ['**/vendor/**', '**/node_modules/**', '**/tmp/**', '**/log/**']

# File AI không được sửa (mặc định đã gồm cấu hình guard, .claude/settings*.json, .mcp.json, .git/hooks, .git/config)
# protected_paths: ['**/.aiguard.yml', '**/.aiguard/**']

# File chứa bí mật: AI không được ghi, không được commit (mặc định: .env, *.pem, *.key, id_rsa, credentials.json...)
# sensitive_paths: ['**/.env', '**/.env.*']
# sensitive_allow: ['**/*.example', '**/*.sample']

# Chặn lệnh shell nguy hiểm
# bash_guard:
#   allow: ['^git reset --hard origin/main$']
#   deny:
#     - pattern: '\bkubectl\s+apply\b'
#       message: Deploy phải qua CI.
"#;

const LINTERS_HINT: &str = "\n# Linter CI chạy trên file đã đổi, chỉ giữ lỗi ở dòng mới (khi AI dừng, pre-commit, `check`).\n# Đầu ra phải có dạng `file:dòng[:cột]: thông báo`. `{files}` trong run = chỗ đặt danh sách file.\n# linters:\n#   - name: rubocop\n#     run: [bundle, exec, rubocop, --format, emacs, --force-exclusion]\n#     files: ['**/*.rb']\n#     cwd: backend            # workspace con (tuỳ chọn)\n#     timeout_secs: 300\n";

const PROJECT_RULES_TEMPLATE: &str = r#"# Luật riêng của dự án. Mỗi luật nên có ví dụ bad/good; kiểm tra bằng `aiguard rules --test`.
rules: []
#  - id: project.no-raw-axios
#    severity: error            # error chặn, warning chỉ nhắc
#    languages: [javascript, typescript, vue]
#    files: source              # all | source | test
#    exclude: ['src/services/httpClient.ts']
#    pattern: '\baxios\.(get|post|put|delete|patch)\s*\('
#    message: Không gọi thẳng axios.
#    fix: Dùng apiClient trong src/services/httpClient.ts.
#    examples:
#      bad: ['axios.get(url)']
#      good: ['apiClient.get(url)']
"#;

/// Không tìm thấy aiguard thì chặn commit (thiếu guard không được coi là "không có lỗi").
const PRE_COMMIT: &str = "#!/bin/sh\n# aiguard: chặn vi phạm mới trong file đã stage\nif ! command -v aiguard >/dev/null 2>&1; then\n  echo 'aiguard: không thấy lệnh aiguard trong PATH; cài lại hoặc tự gỡ hook này.' >&2\n  exit 1\nfi\nexec aiguard check --staged\n";

/// Tool MCP ghi file luật: Claude Code luôn hỏi người dùng trước khi chạy.
pub(crate) const ASK_TOOLS: &[&str] = &["mcp__aiguard__aiguard_promote_rule"];

fn write_if_missing(root: &Path, rel: &str, body: &str, log: &mut Vec<String>) -> Result<()> {
    let path = root.join(rel);
    if path.exists() {
        log.push(format!("giữ nguyên {rel} (đã có)"));
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&path, body)?;
    log.push(format!("tạo {rel}"));
    Ok(())
}

pub(crate) fn read_json(path: &Path) -> Result<Value> {
    if !path.exists() {
        return Ok(json!({}));
    }
    let text = std::fs::read_to_string(path)?;
    serde_json::from_str(crate::config::strip_bom(&text))
        .with_context(|| format!("{} không phải JSON hợp lệ; sửa tay trước", path.display()))
}

fn write_json(path: &Path, v: &Value) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, serde_json::to_string_pretty(v)? + "\n")?;
    Ok(())
}

/// Thêm tool vào `permissions.ask` để Claude Code hỏi người dùng trước khi chạy.
pub fn merge_ask_permissions(settings: &mut Value) -> Result<bool> {
    let obj = settings
        .as_object_mut()
        .context("settings phải là object JSON")?;
    let perms = obj.entry("permissions").or_insert_with(|| json!({}));
    let perms = perms
        .as_object_mut()
        .context("`permissions` phải là object")?;
    let ask = perms.entry("ask").or_insert_with(|| json!([]));
    let ask = ask
        .as_array_mut()
        .context("`permissions.ask` phải là mảng")?;
    let mut changed = false;
    for tool in ASK_TOOLS {
        if !ask.iter().any(|v| v.as_str() == Some(tool)) {
            ask.push(json!(tool));
            changed = true;
        }
    }
    Ok(changed)
}

/// Hook của aiguard: (sự kiện, matcher, đối số sau tên chương trình).
const HOOKS: &[(&str, Option<&str>, &str)] = &[
    ("SessionStart", None, "hook session-start"),
    (
        "PreToolUse",
        Some("Bash|Read|Write|Edit|MultiEdit|NotebookEdit"),
        "hook pre-tool-use",
    ),
    (
        "PostToolUse",
        Some("Bash|Write|Edit|MultiEdit|NotebookEdit"),
        "hook post-tool-use",
    ),
    ("Stop", None, "hook stop"),
];

/// Lệnh hook có phải của aiguard cho sự kiện này không (`aiguard hook stop`,
/// `/abs/aiguard hook stop`, `"/có dấu cách/aiguard" hook stop`).
fn is_aiguard_hook(command: &str, args: &str) -> bool {
    let Some(prog) = command.strip_suffix(args).map(str::trim_end) else {
        return false;
    };
    let prog = prog.trim_matches('"').trim_matches('\'');
    prog == "aiguard" || prog.ends_with("/aiguard")
}

/// Tên chương trình trong lệnh hook; đường dẫn có khoảng trắng thì đặt trong ngoặc kép.
pub fn hook_program(program: &str) -> String {
    if program.contains(char::is_whitespace) {
        format!("\"{program}\"")
    } else {
        program.to_string()
    }
}

/// Gộp hook aiguard vào settings của Claude Code. `program` là `aiguard` (settings của dự án,
/// dùng chung qua git) hoặc đường dẫn tuyệt đối (settings của người dùng). Hook aiguard đã có
/// với chương trình khác (cài lại ở chỗ khác) thì cập nhật, không thêm bản thứ hai.
pub fn merge_claude_hooks(settings: &mut Value, program: &str) -> Result<bool> {
    // Hook Stop chạy cả linter của dự án (timeout mặc định 300s): đặt thời hạn hook dài hơn.
    let timeout = |event: &str| (event == "Stop").then_some(600);
    let obj = settings
        .as_object_mut()
        .context("settings phải là object JSON")?;
    let hooks = obj.entry("hooks").or_insert_with(|| json!({}));
    let hooks = hooks.as_object_mut().context("`hooks` phải là object")?;
    let mut changed = false;
    for (event, matcher, args) in HOOKS {
        let command = format!("{} {args}", hook_program(program));
        let list = hooks.entry(*event).or_insert_with(|| json!([]));
        let list = list
            .as_array_mut()
            .with_context(|| format!("hooks.{event} phải là mảng"))?;
        let mut present = false;
        for e in list.iter_mut() {
            let mut mine = false;
            if let Some(hs) = e.get_mut("hooks").and_then(Value::as_array_mut) {
                for h in hs {
                    let Some(c) = h.get("command").and_then(Value::as_str) else {
                        continue;
                    };
                    if is_aiguard_hook(c, args) {
                        mine = true;
                        if c != command {
                            h["command"] = json!(command);
                            changed = true;
                        }
                    }
                }
            }
            // Bản mới thêm tool vào matcher (Read): cập nhật nhóm hook của aiguard.
            if mine {
                present = true;
                if let Some(m) = matcher
                    && e.get("matcher").and_then(Value::as_str) != Some(m)
                {
                    e["matcher"] = json!(m);
                    changed = true;
                }
            }
        }
        if present {
            continue;
        }
        let mut hook = json!({"type": "command", "command": command});
        if let Some(t) = timeout(event) {
            hook["timeout"] = json!(t);
        }
        let mut entry = json!({"hooks": [hook]});
        if let Some(m) = matcher {
            entry["matcher"] = json!(m);
        }
        list.push(entry);
        changed = true;
    }
    Ok(changed)
}

/// Bỏ hook aiguard khỏi settings (gỡ cài đặt); nhóm hook rỗng sau khi bỏ thì xoá luôn.
pub fn remove_claude_hooks(settings: &mut Value) -> bool {
    let Some(hooks) = settings.get_mut("hooks").and_then(Value::as_object_mut) else {
        return false;
    };
    let mut changed = false;
    for (event, _, args) in HOOKS {
        let Some(list) = hooks.get_mut(*event).and_then(Value::as_array_mut) else {
            continue;
        };
        for e in list.iter_mut() {
            if let Some(hs) = e.get_mut("hooks").and_then(Value::as_array_mut) {
                let before = hs.len();
                hs.retain(|h| {
                    !h.get("command")
                        .and_then(Value::as_str)
                        .is_some_and(|c| is_aiguard_hook(c, args))
                });
                changed |= hs.len() != before;
            }
        }
        list.retain(|e| {
            e.get("hooks")
                .and_then(Value::as_array)
                .is_none_or(|hs| !hs.is_empty())
        });
    }
    changed
}

/// Module ngôn ngữ có file trong repo, xếp theo số file giảm dần.
pub struct Options {
    pub git_hook: bool,
    pub claude: bool,
    /// Module chọn sẵn (`--languages`); `None` thì tự nhận diện (và hỏi nếu `ask`).
    pub languages: Option<Vec<String>>,
    pub ask: bool,
}

/// File khai báo dự án: thư mục chứa một trong các file này là một workspace.
const MANIFESTS: &[&str] = &[
    "Gemfile",
    "Gemfile.lock",
    ".ruby-version",
    "package.json",
    "go.mod",
    "pyproject.toml",
    "requirements.txt",
    "composer.json",
    "global.json",
    "Cargo.toml",
    "Cargo.lock",
];

/// File solution .NET: project nằm dưới thư mục có solution thuộc workspace của solution đó (version
/// lấy thấp nhất trong các project solution liệt kê), không tách mỗi project thành một workspace.
fn is_solution(name: &str) -> bool {
    name.ends_with(".sln") || name.ends_with(".slnx")
}

fn is_manifest(name: &str) -> bool {
    MANIFESTS.contains(&name) || is_solution(name) || name.ends_with(".csproj")
}

/// Workspace tự nhận diện: thư mục (rỗng = gốc), số file theo module (xếp giảm dần), file khai báo tìm thấy.
pub struct Detected {
    pub path: String,
    pub modules: Vec<(&'static str, usize)>,
    pub manifests: Vec<String>,
}

/// Cargo.toml có bảng `[workspace]`: crate thành viên nằm dưới nó thuộc workspace đó (cargo chạy từ gốc
/// workspace, đường dẫn trong đầu ra clippy tính từ gốc).
fn is_cargo_workspace(root: &Path, rel: &str) -> Result<bool> {
    let text = std::fs::read_to_string(root.join(rel)).with_context(|| format!("đọc {rel}"))?;
    Ok(text.lines().any(|l| {
        l.trim_start().starts_with("[workspace]") || l.trim_start().starts_with("[workspace.")
    }))
}

/// Tìm workspace theo file khai báo dự án; mỗi file nguồn thuộc workspace sâu nhất chứa nó.
pub fn detect_workspaces(root: &Path) -> Result<Vec<Detected>> {
    let engine = Engine::load_with(root, Config::default())?;
    let files = engine.all_files()?;
    let mut dirs = std::collections::BTreeSet::from([String::new()]);
    let mut manifests: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut group_dirs = std::collections::BTreeSet::new();
    let mut project_dirs = Vec::new();
    for f in &files {
        let (dir, name) = f.rsplit_once('/').unwrap_or(("", f.as_str()));
        if !is_manifest(name) {
            continue;
        }
        manifests
            .entry(dir.to_string())
            .or_default()
            .push(name.to_string());
        if name.ends_with(".csproj") || name == "Cargo.toml" || name == "Cargo.lock" {
            if name == "Cargo.toml" && is_cargo_workspace(root, f)? {
                group_dirs.insert(dir.to_string());
                dirs.insert(dir.to_string());
            } else {
                project_dirs.push(dir.to_string());
            }
            continue;
        }
        if is_solution(name) {
            group_dirs.insert(dir.to_string());
        }
        dirs.insert(dir.to_string());
    }
    // Project .NET dưới thư mục có solution, crate dưới Cargo workspace: thuộc workspace đó.
    let grouped = |d: &str| {
        group_dirs
            .iter()
            .any(|s| s.is_empty() || d == s || d.starts_with(&format!("{s}/")))
    };
    for d in project_dirs {
        if !grouped(&d) {
            dirs.insert(d);
        }
    }
    manifests.retain(|d, _| dirs.contains(d));
    let mut deepest_first: Vec<&String> = dirs.iter().collect();
    deepest_first.sort_by_key(|d| std::cmp::Reverse(d.len()));
    let mut counts: BTreeMap<&str, BTreeMap<&'static str, usize>> = BTreeMap::new();
    for f in &files {
        let Some(m) = lang::detect(f).and_then(|l| lang::module_of(l.id)) else {
            continue;
        };
        let owner = deepest_first
            .iter()
            .find(|d| d.is_empty() || f.starts_with(&format!("{d}/")))
            .expect("gốc chứa mọi file");
        *counts
            .entry(owner.as_str())
            .or_default()
            .entry(m.id)
            .or_default() += 1;
    }
    Ok(dirs
        .iter()
        .filter_map(|dir| {
            let mut modules: Vec<_> = counts
                .get(dir.as_str())
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .collect();
            modules.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
            (dir.is_empty() || !modules.is_empty()).then(|| Detected {
                path: dir.clone(),
                modules,
                manifests: manifests.get(dir).cloned().unwrap_or_default(),
            })
        })
        .collect())
}

fn parse_modules(list: &[String]) -> Result<Vec<&'static str>> {
    list.iter()
        .map(|id| id.trim())
        .filter(|id| !id.is_empty())
        .map(|id| lang::module_or_err(id).map(|m| m.id))
        .collect()
}

/// Chọn module cho một workspace: `--languages` (chỉ cho gốc), hỏi người dùng (Enter = nhận gợi ý), hoặc gợi ý.
fn choose_modules(
    ws: &Detected,
    opts: &Options,
    ask: &mut dyn FnMut(&str) -> Result<String>,
) -> Result<Vec<&'static str>> {
    if let (true, Some(list)) = (ws.path.is_empty(), &opts.languages) {
        return parse_modules(list);
    }
    let suggested: Vec<&str> = ws.modules.iter().map(|(id, _)| *id).collect();
    if !opts.ask {
        return Ok(suggested);
    }
    let found: Vec<String> = ws
        .modules
        .iter()
        .map(|(id, n)| format!("{id} ({n} file)"))
        .collect();
    let available = lang::ids();
    let label = if ws.path.is_empty() {
        "gốc repo".to_string()
    } else {
        format!("workspace `{}`", ws.path)
    };
    let answer = ask(&format!(
        "[{label}] Phát hiện: {}. Có: {}.\nModule dùng [{}]: ",
        if found.is_empty() {
            "không có".into()
        } else {
            found.join(", ")
        },
        available.join(", "),
        suggested.join(", ")
    ))?;
    if answer.trim().is_empty() {
        return Ok(suggested);
    }
    parse_modules(&answer.split(',').map(String::from).collect::<Vec<_>>())
}

/// Version tìm được trong `dir` cho các module đã chọn, và thành phần luật cần mà chưa tìm thấy.
fn detect_versions(
    dir: &Path,
    modules: &[&str],
) -> Result<(BTreeMap<String, String>, Vec<String>)> {
    let mut found = BTreeMap::new();
    let mut needed = std::collections::BTreeSet::new();
    for id in modules {
        let m = lang::module_or_err(id)?;
        for (k, v) in (m.detect_versions)(dir)? {
            found.insert(k.to_string(), v);
        }
        for r in crate::rule::parse_file(m.rules, m.id)? {
            // `>=0` = chỉ cần dự án có tool đó (eslint, ccru...): không có thì luật không chạy là
            // đúng, không phải thiếu version cần điền tay.
            needed.extend(
                r.def
                    .requires
                    .iter()
                    .filter(|(_, v)| v.split_whitespace().collect::<String>() != ">=0")
                    .map(|(k, _)| k.clone()),
            );
        }
    }
    let missing = needed
        .into_iter()
        .filter(|k| !found.contains_key(k))
        .collect();
    Ok((found, missing))
}

/// Linter CI gợi ý cho dự án.
struct SuggestedLinter {
    name: &'static str,
    run: &'static [&'static str],
    files: &'static [&'static str],
    append_files: bool,
    /// Lệnh chạy thử lúc init (`--version`): lỗi thì không bật. Có lệnh trên PATH chưa đủ:
    /// `bundle` có mà Ruby / gem của dự án không khớp thì `bundle exec rubocop` vẫn lỗi.
    probe: &'static [&'static str],
    /// Lý do chưa bật được ngay (ghi dạng comment để người dùng sửa rồi bật).
    needs: Option<&'static str>,
}

const RUBY_FILES: &[&str] = &["**/*.rb", "**/*.rake", "**/Gemfile", "**/*.gemspec"];
const JS_FILES: &[&str] = &[
    "**/*.js", "**/*.jsx", "**/*.ts", "**/*.tsx", "**/*.vue", "**/*.mjs", "**/*.cjs",
];

/// Linter CI của dự án, suy từ tool mà module ngôn ngữ phát hiện (Gemfile.lock, package.json...).
fn suggest_linters(versions: &BTreeMap<String, String>) -> Vec<SuggestedLinter> {
    let has = |k: &str| versions.contains_key(k);
    let major = |k: &str| {
        versions
            .get(k)
            .and_then(|v| v.split('.').next())
            .and_then(|m| m.parse::<u32>().ok())
    };
    let s = |name, run, files, append_files, probe| SuggestedLinter {
        name,
        run,
        files,
        append_files,
        probe,
        needs: None,
    };
    let mut out = Vec::new();
    if has("ccru") {
        // ccru = RuboCop của dự án + luật JS / ERB riêng; truyền file thì nó lint cả file,
        // aiguard lọc lại chỉ dòng mới (giống ccru chạy trên diff ở CI).
        out.push(s(
            "ccru",
            &["bundle", "exec", "ccru"],
            &["**/*.rb", "**/*.rake", "**/*.js", "**/*.erb"],
            true,
            // ccru chạy RuboCop của bundle dự án: bundle chạy được là ccru chạy được.
            &["bundle", "exec", "rubocop", "--version"],
        ));
    } else if has("rubocop") {
        out.push(s(
            "rubocop",
            &[
                "bundle",
                "exec",
                "rubocop",
                "--format",
                "emacs",
                "--force-exclusion",
            ],
            RUBY_FILES,
            true,
            &["bundle", "exec", "rubocop", "--version"],
        ));
    }
    if let Some(m) = major("eslint") {
        let mut l = s(
            "eslint",
            &["npx", "--no-install", "eslint", "--format", "unix"],
            JS_FILES,
            true,
            &["npx", "--no-install", "eslint", "--version"],
        );
        // ESLint 9 bỏ formatter `unix` khỏi lõi; `--format unix` tìm gói eslint-formatter-unix.
        if m >= 9 {
            l.needs = Some(
                "ESLint 9: cài gói eslint-formatter-unix (npm i -D eslint-formatter-unix) rồi bật",
            );
        }
        out.push(l);
    }
    if has("ruff") {
        out.push(s(
            "ruff",
            &["ruff", "check", "--output-format", "concise"],
            &["**/*.py"],
            true,
            &["ruff", "--version"],
        ));
    }
    if has("golangci-lint") {
        out.push(s(
            "golangci-lint",
            &["golangci-lint", "run", "./..."],
            &["**/*.go"],
            false,
            &["golangci-lint", "--version"],
        ));
    }
    if has("dotnet") || has("netstandard") || has("csharp") || has("dotnet-framework") {
        // `dotnet build` in lỗi biên dịch + cảnh báo analyzer dạng MSBuild `file(dòng,cột): warning
        // CODE: ...`; nhận project / solution chứ không nhận file nên chạy cả workspace, aiguard
        // lọc lại dòng mới. `-clp:NoSummary`: không in lại danh sách lỗi ở cuối.
        let mut l = s(
            "dotnet-build",
            &["dotnet", "build", "-nologo", "-v:q", "-clp:NoSummary"],
            &[
                "**/*.cs",
                "**/*.cshtml",
                "**/*.razor",
                "**/*.csproj",
                "**/*.props",
            ],
            false,
            &["dotnet", "--version"],
        );
        if !has("dotnet") && !has("netstandard") && has("dotnet-framework") {
            l.needs = Some(
                "dự án .NET Framework: project kiểu cũ (không phải SDK-style) cần MSBuild của Visual Studio; đổi run thành [msbuild, -nologo, -v:q, -clp:NoSummary] nếu `dotnet build` không chạy được, rồi bật",
            );
        }
        out.push(l);
    }
    if has("rust") || has("edition") {
        // `--message-format=short` in `file:dòng:cột: warning: ...`; cargo nhận package chứ không nhận
        // file nên chạy cả workspace, aiguard lọc lại dòng mới.
        out.push(s(
            "clippy",
            &[
                "cargo",
                "clippy",
                "--quiet",
                "--all-targets",
                "--message-format=short",
            ],
            &["**/*.rs", "**/Cargo.toml"],
            false,
            &["cargo", "clippy", "--version"],
        ));
    }
    if has("phpcs") {
        out.push(s(
            "phpcs",
            &["vendor/bin/phpcs", "--report=emacs"],
            &["**/*.php"],
            true,
            &["vendor/bin/phpcs", "--version"],
        ));
    }
    if has("phpstan") {
        out.push(s(
            "phpstan",
            &[
                "vendor/bin/phpstan",
                "analyse",
                "--error-format=raw",
                "--no-progress",
            ],
            &["**/*.php"],
            true,
            &["vendor/bin/phpstan", "--version"],
        ));
    }
    out
}

/// Lệnh có chạy được trên máy không (tìm trong PATH, hoặc đường dẫn tương đối từ `dir`).
fn runnable(dir: &Path, program: &str) -> bool {
    if program.contains('/') {
        return dir.join(program).is_file();
    }
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|p| p.join(program).is_file()))
}

/// Linter có chạy được trong `dir` không: `None` = được, `Some(lý do)` = không (ghi dạng comment).
fn probe_linter(dir: &Path, run0: &str, probe: &[&str]) -> Option<String> {
    let docker = |head: &str| {
        format!(
            "{head}. Dự án chạy trong Docker thì đổi run thành [docker, compose, exec, -T, <service>, ...] và đặt path_prefix là thư mục dự án trong container, rồi bật"
        )
    };
    if !runnable(dir, run0) {
        return Some(docker(&format!("chưa thấy `{run0}` trên máy")));
    }
    let argv: Vec<String> = probe.iter().map(|a| a.to_string()).collect();
    let result = crate::linter::run_with_timeout(
        &argv,
        dir,
        std::time::Duration::from_secs(60),
        probe.first().copied().unwrap_or(""),
    );
    let why = match result {
        Ok((true, _)) => return None,
        Ok((false, out)) => out
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("không có thông báo")
            .chars()
            .take(200)
            .collect::<String>(),
        Err(e) => format!("{e:#}"),
    };
    Some(docker(&format!(
        "chạy thử `{}` lỗi ({why})",
        probe.join(" ")
    )))
}

/// Khối YAML `linters` cho một workspace và các dòng log. Linter chưa chạy được trên máy (dự án
/// chạy trong Docker, thiếu gói) được ghi dạng comment kèm cách bật: bật luôn sẽ chặn mọi lần
/// kiểm tra bằng lỗi "linter không chạy được".
fn yaml_linters(
    cwd: &str,
    versions: &BTreeMap<String, String>,
    probe: &dyn Fn(&str, &[&str]) -> Option<String>,
) -> Result<(String, Vec<String>)> {
    let mut yaml = String::new();
    let mut notes = Vec::new();
    for l in suggest_linters(versions) {
        let mut block = format!(
            "- name: {}\n  run: {}\n  files: {}\n",
            l.name,
            serde_json::to_string(l.run)?,
            serde_json::to_string(l.files)?
        );
        if !cwd.is_empty() {
            block += &format!("  cwd: {}\n", serde_json::to_string(cwd)?);
        }
        if !l.append_files {
            block += "  append_files: false\n";
        }
        let needs = match l.needs {
            Some(n) => Some(n.to_string()),
            None => probe(l.run[0], l.probe),
        };
        match needs {
            None => {
                notes.push(format!(
                    "bật linter `{}` (chạy trên dòng mới khi AI dừng / commit / check)",
                    l.name
                ));
                for line in block.lines() {
                    yaml += &format!("  {line}\n");
                }
            }
            Some(why) => {
                notes.push(format!("linter `{}` ghi dạng comment: {why}", l.name));
                yaml += &format!("  # {why}\n");
                for line in block.lines() {
                    yaml += &format!("  # {line}\n");
                }
            }
        }
    }
    Ok((yaml, notes))
}

/// Phần `reuse_roots` / `golden_examples` của cấu hình mới.
fn reuse_yaml(roots: &[String]) -> Result<String> {
    let mut out = String::from(
        "# Thư mục code dùng chung (helper, service, component, composable...): aiguard_find_reuse /\n# aiguard_context xếp code ở đây lên trước để AI dùng lại thay vì viết mới. Nhận glob\n# ('app/*/concerns'); đường dẫn phải tồn tại. Workspace con khai báo riêng trong `workspaces[].reuse_roots`.\n",
    );
    if roots.is_empty() {
        out += "# reuse_roots: [app/helpers, src/composables]\n";
    } else {
        let items: Vec<String> = roots
            .iter()
            .map(serde_json::to_string)
            .collect::<Result<_, _>>()?;
        out += &format!("reuse_roots: [{}]\n", items.join(", "));
    }
    out += "# File mẫu chuẩn theo vai trò: aiguard_context đưa cho AI khi tạo file cùng vai trò.\n# golden_examples:\n#   controller: app/controllers/users_controller.rb\n#   component: src/components/UserCard.vue\n";
    Ok(out)
}

fn yaml_versions(v: &BTreeMap<String, String>) -> String {
    let items: Vec<String> = v.iter().map(|(k, v)| format!("{k}: \"{v}\"")).collect();
    format!("{{{}}}", items.join(", "))
}

pub fn init(
    root: &Path,
    opts: &Options,
    ask: &mut dyn FnMut(&str) -> Result<String>,
) -> Result<Vec<String>> {
    let mut log = Vec::new();
    if root.join(CONFIG_FILE).exists() {
        log.push(format!("giữ nguyên {CONFIG_FILE} (đã có)"));
    } else {
        let mut root_part = (Vec::new(), BTreeMap::new());
        let mut sub = String::new();
        let mut linters = String::new();
        let detected = detect_workspaces(root)?;
        let ws_paths: Vec<String> = detected.iter().map(|w| w.path.clone()).collect();
        let roots = crate::reuse::suggest_roots(
            &Engine::load_with(root, Config::default())?.all_files()?,
            &ws_paths,
        );
        for ws in detected {
            let modules = choose_modules(&ws, opts, ask)?;
            let (versions, missing) = detect_versions(&root.join(&ws.path), &modules)?;
            let label = if ws.path.is_empty() {
                "(gốc)".to_string()
            } else {
                ws.path.clone()
            };
            let why: Vec<String> = ws
                .modules
                .iter()
                .map(|(id, n)| format!("{id}: {n} file"))
                .chain(ws.manifests.iter().cloned())
                .collect();
            log.push(format!(
                "{label}: module [{}], version {} (căn cứ: {})",
                modules.join(", "),
                yaml_versions(&versions),
                if why.is_empty() {
                    "không có file của module ngôn ngữ nào; chỉ chạy luật chung và checkpoint review".into()
                } else {
                    why.join(", ")
                }
            ));
            let ws_dir = root.join(&ws.path);
            let (found, notes) =
                yaml_linters(&ws.path, &versions, &|run0: &str, probe: &[&str]| {
                    probe_linter(&ws_dir, run0, probe)
                })?;
            log.extend(notes.into_iter().map(|n| format!("{label}: {n}")));
            linters += &found;
            for k in missing {
                log.push(format!("{label}: chưa tìm thấy version {k}, luật theo version {k} chưa chạy (điền tay trong {CONFIG_FILE})"));
            }
            if ws.path.is_empty() {
                root_part = (modules, versions);
            } else {
                sub += &format!(
                    "  - path: {}\n    languages: [{}]\n    versions: {}\n",
                    // Chuỗi JSON là chuỗi YAML hợp lệ: tên thư mục có `#`, `[`, `:` vẫn đọc lại đúng.
                    serde_json::to_string(&ws.path)?,
                    modules.join(", "),
                    yaml_versions(&versions)
                );
            }
        }
        let workspaces = if sub.is_empty() {
            String::new()
        } else {
            format!(
                "\n# Thư mục con có ngôn ngữ / version riêng (init tự tìm theo Gemfile.lock, package.json...)\nworkspaces:\n{sub}"
            )
        };
        let reuse = reuse_yaml(&roots)?;
        if roots.is_empty() {
            log.push("reuse_roots: không thấy thư mục dùng chung quen thuộc; tự khai báo nếu có (aiguard_find_reuse ưu tiên code ở đó)".into());
        } else {
            log.push(format!(
                "reuse_roots: [{}] (thư mục dùng chung tìm thấy, aiguard_find_reuse / aiguard_context xếp code ở đây lên trước; sửa trong {CONFIG_FILE})",
                roots.join(", ")
            ));
        }
        let available = lang::ids();
        let config = CONFIG_TEMPLATE
            .replace("{available}", &available.join(", "))
            .replace("{languages}", &root_part.0.join(", "))
            .replace("{versions}", &format!(" {}", yaml_versions(&root_part.1)))
            .replace("{workspaces}", &workspaces)
            .replace("{reuse}", &reuse)
            .replace(
                "{linters}",
                &if linters.is_empty() {
                    LINTERS_HINT.to_string()
                } else {
                    format!("{LINTERS_HINT}linters:\n{linters}")
                },
            );
        write_if_missing(root, CONFIG_FILE, &config, &mut log)?;
    }
    write_if_missing(
        root,
        ".aiguard/rules/project.yml",
        PROJECT_RULES_TEMPLATE,
        &mut log,
    )?;

    if opts.claude {
        let mcp_path = root.join(".mcp.json");
        let mut mcp = read_json(&mcp_path)?;
        let servers = mcp
            .as_object_mut()
            .context(".mcp.json phải là object")?
            .entry("mcpServers")
            .or_insert_with(|| json!({}));
        if servers.get("aiguard").is_none() {
            servers["aiguard"] = json!({"command": "aiguard", "args": ["serve"]});
            write_json(&mcp_path, &mcp)?;
            log.push("thêm MCP server aiguard vào .mcp.json".into());
        }
        let settings_path = root.join(".claude/settings.json");
        let mut settings = read_json(&settings_path)?;
        let hooks = merge_claude_hooks(&mut settings, "aiguard")?;
        let ask = merge_ask_permissions(&mut settings)?;
        if hooks || ask {
            write_json(&settings_path, &settings)?;
        }
        if hooks {
            log.push("thêm hook PreToolUse / PostToolUse / Stop vào .claude/settings.json".into());
        }
        if ask {
            log.push(
                "thêm aiguard_promote_rule vào permissions.ask (luôn hỏi trước khi ghi luật)"
                    .into(),
            );
        }
    }

    if opts.git_hook {
        let hook = git::hooks_dir(root)?.join("pre-commit");
        if hook.exists() {
            let body = std::fs::read_to_string(&hook)
                .with_context(|| format!("đọc {}", hook.display()))?;
            if body.contains("aiguard check --staged") {
                log.push(format!("giữ nguyên {} (đã gọi aiguard)", hook.display()));
            } else {
                log.push(format!(
                    "đã có {} (không phải của aiguard): tự thêm dòng `aiguard check --staged || exit 1` vào đó",
                    hook.display()
                ));
            }
        } else {
            std::fs::create_dir_all(hook.parent().expect("hooks có thư mục cha"))?;
            std::fs::write(&hook, PRE_COMMIT)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755))?;
            }
            log.push(format!("tạo git hook {}", hook.display()));
        }
    }
    Ok(log)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doc_json_co_bom_duoc() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("global.json");
        std::fs::write(&p, "\u{feff}{\"sdk\": {\"version\": \"8.0.100\"}}").unwrap();
        assert_eq!(read_json(&p).unwrap()["sdk"]["version"], "8.0.100");
    }

    #[test]
    fn goi_y_linter_theo_tool_cua_du_an_va_yaml_doc_lai_duoc() {
        let v: BTreeMap<String, String> = [
            ("ccru", "0.1.7"),
            ("rubocop", "0.35.1"),
            ("eslint", "9.1.0"),
            ("golangci-lint", "0"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        // Có `bundle` trên máy, chưa có `golangci-lint`.
        let (y, notes) = yaml_linters("web app", &v, &|p: &str, _: &[&str]| {
            (p != "bundle").then(|| "chưa thấy".to_string())
        })
        .unwrap();
        let cfg: Config = serde_yaml::from_str(&format!("linters:\n{y}")).unwrap();
        let names: Vec<&str> = cfg.linters.iter().map(|l| l.name.as_str()).collect();
        // ccru đã gồm rubocop. ESLint 9 cần gói formatter, golangci-lint không có trên máy: ghi
        // dạng comment, không bật (bật sẽ chặn mọi lần kiểm tra bằng lỗi linter không chạy được).
        assert_eq!(names, vec!["ccru"]);
        assert_eq!(cfg.linters[0].cwd.as_deref(), Some("web app"));
        assert!(
            y.contains("# - name: eslint") && y.contains("eslint-formatter-unix"),
            "{y}"
        );
        assert!(
            y.contains("# - name: golangci-lint") && y.contains("chưa thấy"),
            "{y}"
        );
        assert!(y.contains("#   append_files: false"), "{y}");
        assert_eq!(notes.len(), 3);
        // Bỏ comment thì là cấu hình hợp lệ.
        let on = y.replace("  # - ", "  - ").replace("  #   ", "    ");
        let on: String = on
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .map(|l| format!("{l}\n"))
            .collect();
        let cfg: Config = serde_yaml::from_str(&format!("linters:\n{on}")).unwrap();
        assert_eq!(cfg.linters.len(), 3);
        assert!(!cfg.linters[2].append_files);
        let (y, notes) = yaml_linters("", &BTreeMap::new(), &|_: &str, _: &[&str]| None).unwrap();
        assert!(y.is_empty() && notes.is_empty());
        // .NET: `dotnet build` chạy theo project / solution (không truyền file); máy không có
        // `dotnet` thì ghi dạng comment.
        let v: BTreeMap<String, String> = [("dotnet".to_string(), "8.0".to_string())].into();
        let (y, _) = yaml_linters("app/backend", &v, &|_: &str, _: &[&str]| {
            Some("chưa thấy `dotnet` trên máy".into())
        })
        .unwrap();
        assert!(
            y.contains("# - name: dotnet-build") && y.contains("#   append_files: false"),
            "{y}"
        );
        let (y, _) = yaml_linters("app/backend", &v, &|p: &str, _: &[&str]| {
            (p != "dotnet").then(|| "chưa thấy".to_string())
        })
        .unwrap();
        let cfg: Config = serde_yaml::from_str(&format!("linters:\n{y}")).unwrap();
        assert_eq!(cfg.linters[0].run[..2], ["dotnet", "build"]);
        // Có `bundle` nhưng chạy thử `bundle exec rubocop --version` lỗi (Ruby / gem của dự án
        // không khớp máy): không bật, ghi lý do.
        let v: BTreeMap<String, String> = [("rubocop".to_string(), "1.60".to_string())].into();
        let (y, notes) = yaml_linters("", &v, &|_: &str, probe: &[&str]| {
            assert_eq!(probe, ["bundle", "exec", "rubocop", "--version"]);
            Some("chạy thử lỗi (Could not find gem)".into())
        })
        .unwrap();
        assert!(
            y.contains("# - name: rubocop") && y.contains("Could not find gem"),
            "{y}"
        );
        assert!(notes[0].contains("ghi dạng comment"), "{notes:?}");
    }

    #[test]
    fn chay_thu_linter_that() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(probe_linter(d.path(), "sh", &["sh", "-c", "exit 0"]), None);
        let why = probe_linter(
            d.path(),
            "sh",
            &["sh", "-c", "echo Could not find ruby_llm >&2; exit 7"],
        )
        .unwrap();
        assert!(
            why.contains("Could not find ruby_llm") && why.contains("docker"),
            "{why}"
        );
        assert!(
            probe_linter(d.path(), "khong-co-lenh-nay", &["x"])
                .unwrap()
                .contains("chưa thấy")
        );
    }

    #[test]
    fn gop_hook_khong_trung_va_giu_cau_hinh_cu() {
        let mut s = json!({"model": "x", "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "other"}]}]}});
        assert!(merge_claude_hooks(&mut s, "aiguard").unwrap());
        assert!(!merge_claude_hooks(&mut s, "aiguard").unwrap());
        assert_eq!(s["model"], "x");
        assert_eq!(s["hooks"]["Stop"].as_array().unwrap().len(), 2);
        assert_eq!(s["hooks"]["Stop"][1]["hooks"][0]["timeout"], 600);
        assert_eq!(
            s["hooks"]["PreToolUse"][0]["matcher"],
            "Bash|Read|Write|Edit|MultiEdit|NotebookEdit"
        );
        // Bản cũ thiếu Read trong matcher: cập nhật.
        s["hooks"]["PreToolUse"][0]["matcher"] = json!("Bash|Write|Edit|MultiEdit|NotebookEdit");
        assert!(merge_claude_hooks(&mut s, "aiguard").unwrap());
        assert_eq!(
            s["hooks"]["PreToolUse"][0]["matcher"],
            "Bash|Read|Write|Edit|MultiEdit|NotebookEdit"
        );
        // Cài lại ở chỗ khác: cập nhật đường dẫn, không thêm hook thứ hai.
        assert!(merge_claude_hooks(&mut s, "/opt/my tools/aiguard").unwrap());
        assert_eq!(s["hooks"]["Stop"].as_array().unwrap().len(), 2);
        assert_eq!(
            s["hooks"]["Stop"][1]["hooks"][0]["command"],
            "\"/opt/my tools/aiguard\" hook stop"
        );
        assert!(!merge_claude_hooks(&mut s, "/opt/my tools/aiguard").unwrap());
        // Gỡ: chỉ bỏ hook aiguard, giữ hook khác.
        assert!(remove_claude_hooks(&mut s));
        assert_eq!(s["hooks"]["Stop"].as_array().unwrap().len(), 1);
        assert_eq!(s["hooks"]["Stop"][0]["hooks"][0]["command"], "other");
        assert!(s["hooks"]["PreToolUse"].as_array().unwrap().is_empty());
        assert!(!remove_claude_hooks(&mut s));
        // Lệnh khác có chữ aiguard không bị nhầm là hook aiguard.
        assert!(!is_aiguard_hook("myaiguard hook stop", "hook stop"));
        assert!(!is_aiguard_hook("aiguard hook stopx", "hook stop"));
    }

    #[test]
    fn init_tao_file_va_chay_lai_khong_doi() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("app")).unwrap();
        std::fs::write(d.path().join("app/a.rb"), "x = 1\n").unwrap();
        std::fs::write(d.path().join("app/b.rb"), "x = 1\n").unwrap();
        std::fs::write(d.path().join("app/c.ts"), "x = 1\n").unwrap();
        std::fs::write(d.path().join(".ruby-version"), "3.3.3\n").unwrap();
        let opts = Options {
            git_hook: false,
            claude: true,
            languages: None,
            ask: false,
        };
        let mut no_ask = |_: &str| -> Result<String> { panic!("không được hỏi") };
        let log = init(d.path(), &opts, &mut no_ask).unwrap();
        assert!(
            log.iter()
                .any(|l| l.contains("chưa tìm thấy version rails")),
            "{log:?}"
        );
        let cfg = std::fs::read_to_string(d.path().join(".aiguard.yml")).unwrap();
        assert!(cfg.contains("languages: [ruby, javascript]"), "{cfg}");
        let mcp = read_json(&d.path().join(".mcp.json")).unwrap();
        assert_eq!(mcp["mcpServers"]["aiguard"]["args"][0], "serve");
        let settings = read_json(&d.path().join(".claude/settings.json")).unwrap();
        assert_eq!(
            settings["permissions"]["ask"][0],
            "mcp__aiguard__aiguard_promote_rule"
        );
        let log = init(d.path(), &opts, &mut no_ask).unwrap();
        assert!(log.iter().all(|l| l.starts_with("giữ nguyên")), "{log:?}");
        assert!(cfg.contains("ruby: \"3.3.3\""), "{cfg}");
        // Template cấu hình phải nạp được; luật cần version rails bị bỏ qua và báo lý do.
        let e = crate::engine::Engine::load(d.path()).unwrap();
        assert!(
            e.workspace_of("a.rb")
                .skipped
                .iter()
                .any(|(id, why)| id == "ruby.rails.update-attributes" && why.contains("rails"))
        );
        assert!(
            e.workspace_of("a.rb")
                .skipped
                .iter()
                .any(|(id, why)| id == "ruby.compat.dig" && why.contains("không thoả"))
        );
    }

    #[test]
    fn init_tim_workspace_monorepo() {
        let d = tempfile::tempdir().unwrap();
        let w = |rel: &str, body: &str| {
            let p = d.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        let lock = |rails: &str, ruby: &str| {
            format!("GEM\n  specs:\n    rails ({rails})\n\nRUBY VERSION\n   ruby {ruby}p0\n")
        };
        w("legacy/Gemfile.lock", &lock("3.2.22", "2.1.5"));
        w("legacy/app/a.rb", "x\n");
        w("api/Gemfile.lock", &lock("7.1.3.4", "3.3.3"));
        w("api/app/a.rb", "x\n");
        w(
            "frontend/package.json",
            r#"{"engines": {"node": ">=20"}, "dependencies": {"vue": "^3.4.0"}}"#,
        );
        w("frontend/src/a.ts", "x\n");
        w("frontend/src/composables/useA.ts", "x\n");
        w("api/app/services/s.rb", "x\n");
        w("frontend/node_modules/x/package.json", "{}");
        w("frontend/node_modules/x/i.js", "x\n");
        w("docs/package.json", "{}"); // không có file nguồn: không thành workspace
        w("scripts/run.sh", "x\n");
        let found: Vec<(String, Vec<&str>)> = detect_workspaces(d.path())
            .unwrap()
            .into_iter()
            .map(|w| (w.path, w.modules.into_iter().map(|(m, _)| m).collect()))
            .collect();
        assert_eq!(
            found,
            vec![
                (String::new(), vec![]),
                ("api".into(), vec!["ruby"]),
                ("frontend".into(), vec!["javascript"]),
                ("legacy".into(), vec!["ruby"]),
            ]
        );
        let opts = Options {
            git_hook: false,
            claude: false,
            languages: None,
            ask: false,
        };
        let mut no_ask = |_: &str| -> Result<String> { panic!("không được hỏi") };
        init(d.path(), &opts, &mut no_ask).unwrap();
        let cfg = std::fs::read_to_string(d.path().join(".aiguard.yml")).unwrap();
        assert!(cfg.contains("  - path: \"legacy\"\n    languages: [ruby]\n    versions: {rails: \"3.2.22\", ruby: \"2.1.5\"}"), "{cfg}");
        assert!(
            cfg.contains("versions: {node: \"20\", vue: \"3.4.0\"}"),
            "{cfg}"
        );
        // Thư mục dùng chung có thật của từng workspace; cấu hình nạp lại và kiểm tồn tại được.
        assert!(
            cfg.contains("reuse_roots: [\"api/app/services\", \"frontend/src/composables\"]"),
            "{cfg}"
        );
        let e = crate::engine::Engine::load(d.path()).unwrap();
        crate::reuse::ReuseConfig::load(&e).unwrap();
        let ids = |rel: &str, t: &str| -> Vec<String> {
            e.scan_text(rel, t, crate::rule::Stage::Ci)
                .into_iter()
                .map(|f| f.rule_id)
                .collect()
        };
        assert_eq!(
            ids("legacy/app/b.rb", "x = u&.name\n"),
            vec!["ruby.compat.safe-navigation"]
        );
        assert!(ids("api/app/b.rb", "x = u&.name\n").is_empty());
    }

    #[cfg(all(feature = "csharp", feature = "javascript"))]
    #[test]
    fn init_tim_workspace_dotnet_theo_solution() {
        let d = tempfile::tempdir().unwrap();
        let w = |rel: &str, body: &str| {
            let p = d.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        let csproj = |tfm: &str| {
            format!(
                "<Project Sdk=\"Microsoft.NET.Sdk.Web\">\n  <PropertyGroup>\n    <TargetFramework>{tfm}</TargetFramework>\n  </PropertyGroup>\n</Project>\n"
            )
        };
        w(
            "app/backend/App.sln",
            "Microsoft Visual Studio Solution File, Format Version 12.00\nProject(\"{X}\") = \"Api\", \"src\\Api\\Api.csproj\", \"{1}\"\nEndProject\nProject(\"{X}\") = \"Old\", \"src\\Old\\Old.csproj\", \"{2}\"\nEndProject\n",
        );
        w("app/backend/src/Api/Api.csproj", &csproj("net8.0"));
        w("app/backend/src/Api/Program.cs", "x\n");
        w("app/backend/src/Old/Old.csproj", &csproj("net6.0"));
        w("app/backend/src/Old/A.cs", "x\n");
        // Project không thuộc solution nào: workspace riêng.
        w("tools/Gen/Gen.csproj", &csproj("net9.0"));
        w("tools/Gen/Gen.cs", "x\n");
        w(
            "app/frontend/package.json",
            r#"{"dependencies": {"vue": "^3.4.0"}}"#,
        );
        w("app/frontend/src/a.ts", "x\n");
        let found: Vec<(String, Vec<&str>)> = detect_workspaces(d.path())
            .unwrap()
            .into_iter()
            .map(|w| (w.path, w.modules.into_iter().map(|(m, _)| m).collect()))
            .collect();
        assert_eq!(
            found,
            vec![
                (String::new(), vec![]),
                ("app/backend".into(), vec!["csharp"]),
                ("app/frontend".into(), vec!["javascript"]),
                ("tools/Gen".into(), vec!["csharp"]),
            ]
        );
        let opts = Options {
            git_hook: false,
            claude: false,
            languages: None,
            ask: false,
        };
        let mut no_ask = |_: &str| -> Result<String> { panic!("không được hỏi") };
        init(d.path(), &opts, &mut no_ask).unwrap();
        let cfg = std::fs::read_to_string(d.path().join(".aiguard.yml")).unwrap();
        // Version thấp nhất trong các project của solution: net6.0 = C# 10.
        assert!(
            cfg.contains("  - path: \"app/backend\"\n    languages: [csharp]\n    versions: {aspnetcore: \"6.0\", csharp: \"10.0\", dotnet: \"6.0\"}"),
            "{cfg}"
        );
        let e = crate::engine::Engine::load(d.path()).unwrap();
        let ids = |rel: &str, t: &str| -> Vec<String> {
            e.scan_text(rel, t, crate::rule::Stage::Ci)
                .into_iter()
                .map(|f| f.rule_id)
                .collect()
        };
        assert_eq!(
            ids("app/backend/src/Api/A.cs", "int[] ids = [1, 2];\n"),
            vec!["csharp.compat.collection-expression"]
        );
        assert!(ids("tools/Gen/B.cs", "int[] ids = [1, 2];\n").is_empty());
    }

    #[cfg(feature = "rust")]
    #[test]
    fn init_cargo_workspace_gom_crate_thanh_vien() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join(".git")).unwrap();
        let w = |rel: &str, body: &str| {
            let p = d.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        w(
            "svc/Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.package]\nedition = \"2021\"\nrust-version = \"1.70\"\n",
        );
        w("svc/Cargo.lock", "version = 3\n");
        w(
            "svc/crates/a/Cargo.toml",
            "[package]\nname = \"a\"\nedition.workspace = true\nrust-version.workspace = true\n",
        );
        w("svc/crates/a/src/lib.rs", "pub fn f() {}\n");
        w(
            "tool/Cargo.toml",
            "[package]\nname = \"tool\"\nedition = \"2024\"\n",
        );
        w("tool/src/main.rs", "fn main() {}\n");
        let found: Vec<String> = detect_workspaces(d.path())
            .unwrap()
            .into_iter()
            .map(|w| w.path)
            .collect();
        assert_eq!(found, vec!["", "svc", "tool"]);
        let (v, _) = detect_versions(&d.path().join("svc"), &["rust"]).unwrap();
        assert_eq!(v.get("rust").map(String::as_str), Some("1.70"));
        let (y, _) =
            yaml_linters("svc", &v, &|_: &str, _: &[&str]| Some("chưa thấy".into())).unwrap();
        assert!(
            y.contains("# - name: clippy") && y.contains("--message-format=short"),
            "{y}"
        );
    }

    #[test]
    fn init_hoi_ngon_ngu() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a.rb"), "x\n").unwrap();
        let opts = Options {
            git_hook: false,
            claude: false,
            languages: None,
            ask: true,
        };
        let asked = std::cell::RefCell::new(String::new());
        let mut ask = |q: &str| -> Result<String> {
            *asked.borrow_mut() = q.to_string();
            Ok("python".into())
        };
        init(d.path(), &opts, &mut ask).unwrap();
        assert!(
            asked.borrow().contains("ruby (1 file)"),
            "{}",
            asked.borrow()
        );
        let cfg = std::fs::read_to_string(d.path().join(".aiguard.yml")).unwrap();
        assert!(cfg.contains("languages: [python]"));
        let bad = Options {
            languages: Some(vec!["cobol".into()]),
            ..opts
        };
        let d2 = tempfile::tempdir().unwrap();
        assert!(init(d2.path(), &bad, &mut ask).is_err());
    }

    #[test]
    fn settings_hong_thi_bao_loi_khong_ghi_de() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join(".claude")).unwrap();
        let opts = Options {
            git_hook: false,
            claude: true,
            languages: Some(vec![]),
            ask: false,
        };
        let mut no_ask = |_: &str| -> Result<String> { panic!("không được hỏi") };
        for bad in [
            "{hỏng",
            "[]",
            r#"{"hooks": []}"#,
            r#"{"permissions": {"ask": "x"}}"#,
        ] {
            std::fs::write(d.path().join(".claude/settings.json"), bad).unwrap();
            assert!(init(d.path(), &opts, &mut no_ask).is_err(), "{bad}");
            assert_eq!(
                std::fs::read_to_string(d.path().join(".claude/settings.json")).unwrap(),
                bad
            );
        }
    }

    #[test]
    fn git_hook_chan_khi_thieu_aiguard() {
        let d = crate::git::testutil::repo();
        let opts = Options {
            git_hook: true,
            claude: false,
            languages: Some(vec![]),
            ask: false,
        };
        let mut no_ask = |_: &str| -> Result<String> { panic!("không được hỏi") };
        init(d.path(), &opts, &mut no_ask).unwrap();
        let hook = d.path().join(".git/hooks/pre-commit");
        let out = std::process::Command::new("/bin/sh")
            .arg(&hook)
            .env("PATH", "/nonexistent")
            .current_dir(d.path())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
    }
}
