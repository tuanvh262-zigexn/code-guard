mod ast;
mod baseline;
mod bash;
mod config;
mod context;
mod decision;
mod doctor;
mod engine;
mod finding;
mod git;
mod hook;
mod init;
mod lang;
mod linter;
mod mcp;
mod proc;
mod promote;
mod quality;
mod report;
mod reuse;
mod review;
mod rule;
mod session;
mod setup;
mod update;
mod version;
mod workspace;

use anyhow::{Context, Result, bail};
use baseline::Baseline;
use clap::{Parser, Subcommand};
use engine::Engine;
use finding::has_errors;
use rule::{FileKind, Scope, Stage};
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "aiguard",
    version,
    about = "Guardrail cho code do AI viết: hook Claude Code, git pre-commit, MCP server."
)]
struct Cli {
    /// Gốc repo (mặc định: gốc git của thư mục hiện tại).
    #[arg(long, global = true)]
    root: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Cắm aiguard vào Claude Code cho mọi dự án trên máy: MCP server (mức user) + hook trong
    /// ~/.claude/settings.json. Chạy lại sau khi cài bản mới / đổi chỗ cài.
    Setup {
        /// Chỉ đăng ký MCP server, không thêm hook.
        #[arg(long, conflicts_with = "no_mcp")]
        no_hooks: bool,
        /// Chỉ thêm hook, không đăng ký MCP server.
        #[arg(long)]
        no_mcp: bool,
        /// Gỡ: bỏ MCP server và hook aiguard (giữ cấu hình khác).
        #[arg(long, conflicts_with = "refresh")]
        uninstall: bool,
        /// Chỉ làm mới phần đã cài (sau `aiguard update`).
        #[arg(long, hide = true)]
        refresh: bool,
    },
    /// Cập nhật aiguard lên bản phát hành mới nhất trên GitHub (kiểm SHA256 trước khi thay).
    Update {
        /// Chỉ kiểm tra có bản mới không.
        #[arg(long)]
        check: bool,
    },
    /// Giải thích guard xử lý một lệnh shell thế nào (chặn / hỏi / cho qua, luật nào) ở thư mục
    /// hiện tại.
    Explain {
        /// Lệnh shell, ví dụ `aiguard explain "git reset --hard"`.
        command: String,
    },
    /// Kiểm cài đặt: hook đủ tool, không trùng, MCP, cấu hình đọc được, guard chặn đúng.
    Doctor,
    /// Thống kê các lần guard chặn / hỏi gần đây theo luật.
    Stats {
        /// Số ngày gần nhất.
        #[arg(long, default_value_t = 7)]
        days: u64,
    },
    /// Tạo .aiguard.yml, luật dự án, cắm hook + MCP vào Claude Code.
    Init {
        /// Tạo thêm git pre-commit hook.
        #[arg(long)]
        git_hook: bool,
        /// Không động vào .claude/settings.json và .mcp.json.
        #[arg(long)]
        no_claude: bool,
        /// Module ngôn ngữ, ví dụ `ruby,javascript` (không hỏi).
        #[arg(long, value_delimiter = ',')]
        languages: Option<Vec<String>>,
        /// Không hỏi, nhận ngôn ngữ tự nhận diện.
        #[arg(long)]
        yes: bool,
    },
    /// Kiểm tra vi phạm MỚI (mặc định: file đã đổi so với HEAD). Thoát mã 1 nếu có lỗi.
    Check {
        /// Chỉ file đã stage (dùng cho pre-commit).
        #[arg(long, conflicts_with = "all")]
        staged: bool,
        /// Toàn repo, trừ baseline (dùng cho CI).
        #[arg(long, conflicts_with = "base")]
        all: bool,
        /// Mọi thay đổi của nhánh (đã và chưa commit) so với điểm rẽ nhánh từ ref này, ví dụ
        /// `origin/master`: giống CI chỉ lint phần mới của PR (ccru, rubocop trên diff).
        #[arg(long, conflicts_with = "staged")]
        base: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Báo cáo toàn bộ vi phạm (kể cả nợ cũ).
    Audit {
        #[arg(long)]
        json: bool,
        /// Số vi phạm in chi tiết (0 = chỉ tóm tắt).
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Khoá nợ hiện tại vào baseline. Chỉ cho co lại, trừ khi có --allow-grow. Bí mật không bao giờ vào baseline.
    Baseline {
        #[arg(long)]
        allow_grow: bool,
    },
    /// Liệt kê luật; --test kiểm tra ví dụ bad/good của mọi luật.
    Rules {
        #[arg(long)]
        test: bool,
    },
    /// Câu hỏi review (lens security / correctness / fallback / performance / db / infra) cho các
    /// file đã đổi. Mặc định: working tree so với HEAD; --base: nhánh hiện tại so với điểm rẽ từ ref.
    Review {
        /// Ref gốc của PR, ví dụ `origin/main`.
        #[arg(long)]
        base: Option<String>,
    },
    /// Thêm / sửa luật trong <rules_dir>/promoted.yml từ lỗi bắt được khi review.
    Promote(Box<PromoteArgs>),
    /// Mọi chỗ dùng một tên (class, hàm, hằng...) theo AST, không tính comment / chuỗi; chỗ định
    /// nghĩa xếp trước. Dùng trước khi đổi tên / đổi chữ ký.
    Refs {
        /// Tên cần tìm, ví dụ `find_user`, `User.find` (lấy đoạn cuối).
        name: String,
        /// Chỉ tìm trong thư mục / file này (tương đối từ thư mục hiện tại).
        #[arg(long)]
        path: Option<PathBuf>,
        /// Số dòng kết quả tối đa (1..400).
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u16).range(1..=400))]
        limit: u16,
        /// Tìm ở commit này (branch, tag, sha) thay cho working tree, không cần checkout.
        #[arg(long)]
        rev: Option<String>,
    },
    /// Tìm code có sẵn để dùng lại (component, composable, service, helper, hàm, class, hằng...)
    /// trong kho symbol của repo (cache ở .git/aiguard-symbols).
    Reuse {
        /// Tên hoặc vài từ, ví dụ `permission`, `format date`.
        query: String,
        /// Lọc theo loại (class, function, component, composable, const...) hoặc vai trò file
        /// (service, helper, store...).
        #[arg(long)]
        kind: Option<String>,
        /// Chỉ tìm trong thư mục / file này (tương đối từ thư mục hiện tại).
        #[arg(long)]
        path: Option<PathBuf>,
        /// Số kết quả tối đa (1..100).
        #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u16).range(1..=100))]
        limit: u16,
    },
    /// Ngữ cảnh cho một file sắp tạo / sửa: luật, câu hỏi review, file mẫu, file bên cạnh, quy ước
    /// đặt tên, code có sẵn liên quan.
    Context {
        /// File (tương đối từ thư mục hiện tại; chưa cần tồn tại).
        path: PathBuf,
        /// Chỉ in các phần này: rules, review, golden, files, reuse (bỏ trống: tất cả).
        #[arg(long, value_delimiter = ',')]
        sections: Vec<String>,
    },
    /// Xếp hạng hàm phức tạp nhất theo AST (độ phức tạp vòng, độ lồng, số dòng, số tham số),
    /// không tính file test.
    Complexity {
        /// Chỉ trong thư mục / file này (tương đối từ thư mục hiện tại).
        path: Option<PathBuf>,
        /// Số hàm in ra.
        #[arg(long, default_value_t = 20)]
        top: usize,
        /// Chỉ in hàm có độ phức tạp vòng từ mức này.
        #[arg(long, default_value_t = 10)]
        min_cc: usize,
    },
    /// Hook cho Claude Code (đọc JSON từ stdin).
    Hook {
        #[arg(value_enum)]
        event: hook::Event,
    },
    /// Chạy MCP server qua stdio.
    Serve,
}

#[derive(clap::Args)]
struct PromoteArgs {
    #[arg(long)]
    id: String,
    #[arg(long)]
    pattern: String,
    #[arg(long)]
    message: String,
    #[arg(long)]
    not_pattern: Option<String>,
    #[arg(long)]
    fix: Option<String>,
    #[arg(long, value_delimiter = ',')]
    languages: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    paths: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    exclude: Vec<String>,
    #[arg(long, value_enum, default_value = "all")]
    files: FileKind,
    #[arg(long, value_enum, default_value = "code")]
    scope: Scope,
    /// Điều kiện version, ví dụ `--requires 'rails=>=6.1'` (lặp lại được).
    #[arg(long = "requires")]
    requires: Vec<String>,
    /// Ví dụ dòng vi phạm (lặp lại được, bắt buộc ít nhất 1).
    #[arg(long = "bad", required = true)]
    bad: Vec<String>,
    #[arg(long = "good")]
    good: Vec<String>,
    #[arg(long)]
    warning: bool,
    #[arg(long)]
    dry_run: bool,
}

fn resolve_root(arg: Option<PathBuf>) -> Result<PathBuf> {
    let dir = match arg {
        Some(p) => p,
        None => std::env::current_dir()?,
    };
    Ok(git::toplevel(&dir)?.unwrap_or(dir))
}

fn run(cli: Cli) -> Result<ExitCode> {
    // Hook tự xác định gốc repo theo file / `cwd` trong JSON của Claude Code.
    if let Cmd::Hook { event } = cli.cmd {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        let input: serde_json::Value =
            serde_json::from_str(&buf).context("stdin của hook không phải JSON")?;
        let out = hook::run(event, &input)?;
        if !out.is_empty() {
            println!("{out}");
        }
        return Ok(ExitCode::SUCCESS);
    }

    if let Cmd::Setup {
        no_hooks,
        no_mcp,
        uninstall,
        refresh,
    } = cli.cmd
    {
        let opts = setup::Options {
            mcp: !no_mcp,
            hooks: !no_hooks,
            uninstall,
            refresh,
        };
        for line in setup::setup(&opts)? {
            println!("- {line}");
        }
        if !uninstall && !refresh {
            println!(
                "Xong. Phiên Claude Code đang mở vẫn dùng công cụ cũ: thoát hẳn rồi mở lại; gõ /mcp để thấy aiguard."
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

    if let Cmd::Stats { days } = cli.cmd {
        print!("{}", decision::stats(days)?);
        return Ok(ExitCode::SUCCESS);
    }
    if let Cmd::Doctor = cli.cmd {
        let (report, ok) = doctor::run()?;
        print!("{report}");
        return Ok(if ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    if let Cmd::Update { check } = cli.cmd {
        for line in update::update(check)? {
            println!("- {line}");
        }
        return Ok(ExitCode::SUCCESS);
    }

    let root = resolve_root(cli.root)?;
    match cli.cmd {
        Cmd::Init {
            git_hook,
            no_claude,
            languages,
            yes,
        } => {
            use std::io::{IsTerminal, Write};
            let opts = init::Options {
                git_hook,
                claude: !no_claude,
                ask: !yes && languages.is_none() && std::io::stdin().is_terminal(),
                languages,
            };
            let mut ask = |q: &str| -> Result<String> {
                print!("{q}");
                std::io::stdout().flush()?;
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                Ok(line)
            };
            for line in init::init(&root, &opts, &mut ask)? {
                println!("- {line}");
            }
            println!(
                "Xong. Chạy `aiguard audit` để xem hiện trạng, rồi `aiguard baseline` để khoá nợ cũ."
            );
        }
        Cmd::Check {
            staged,
            all,
            base,
            json,
        } => {
            let engine = Engine::load(&root)?;
            if let Some(n) = engine.cfg_note() {
                eprintln!("{n}");
            }
            let findings = if staged {
                engine.check_staged()?
            } else if let Some(b) = base {
                engine.check_base(&b)?
            } else if all {
                let scan = engine.check_all()?;
                report::skipped(&scan.too_large, engine.cfg.max_file_bytes);
                scan.findings
            } else {
                engine.check_changed(Stage::Ci)?
            };
            report::print(&findings, json)?;
            if has_errors(&findings) {
                return Ok(ExitCode::from(1));
            }
        }
        Cmd::Audit { json, limit } => {
            let engine = Engine::load(&root)?;
            let scan = engine.scan_all(Stage::Ci)?;
            report::skipped(&scan.too_large, engine.cfg.max_file_bytes);
            let findings = scan.findings;
            if json {
                report::print(&findings, true)?;
            } else {
                print!("{}", report::summary(&findings));
                if limit > 0 && !findings.is_empty() {
                    println!();
                    print!("{}", report::human(&findings[..findings.len().min(limit)]));
                }
                println!("\n{}", quality::complexity::audit(&engine)?);
                if let Some(b) = Baseline::load(&engine.baseline_path())? {
                    let new = b.new_findings(findings.clone()).len();
                    println!(
                        "Baseline: {} vi phạm mới, {} mục nợ đã được sửa.",
                        new,
                        b.resolved_count(&findings)
                    );
                }
            }
        }
        Cmd::Baseline { allow_grow } => {
            let engine = Engine::load(&root)?;
            let scan = engine.scan_all(Stage::Ci)?;
            report::skipped(&scan.too_large, engine.cfg.max_file_bytes);
            let path = engine.baseline_path();
            let old = Baseline::load(&path)?;
            let resolved = old.as_ref().map_or(0, |b| b.resolved_count(&scan.findings));
            let b = Baseline::ratchet(old.as_ref(), &scan.findings, allow_grow)?;
            b.save(&path)?;
            println!(
                "Đã ghi {} ({} vi phạm, {} mục cũ đã được sửa).",
                path.display(),
                b.len(),
                resolved
            );
            let secrets = scan
                .findings
                .iter()
                .filter(|f| baseline::is_secret(f))
                .count();
            if secrets > 0 {
                println!(
                    "{secrets} bí mật KHÔNG được khoá vào baseline: xoay key và xoá khỏi code (xem `aiguard audit`)."
                );
            }
        }
        Cmd::Review { base } => {
            let engine = Engine::load(&root)?;
            println!("{}", review_text(&engine, base.as_deref())?);
        }
        Cmd::Rules { test } => {
            let engine = Engine::load(&root)?;
            if test {
                let mut failed = 0;
                for r in &engine.rules {
                    if let Err(e) = r.verify_examples() {
                        eprintln!("✗ {e:#}");
                        failed += 1;
                    }
                }
                for c in &engine.checkpoints {
                    if let Err(e) = c.verify_examples() {
                        eprintln!("✗ {e:#}");
                        failed += 1;
                    }
                }
                println!(
                    "{} luật, {} checkpoint review, {} lỗi ví dụ.",
                    engine.rules.len(),
                    engine.checkpoints.len(),
                    failed
                );
                if failed > 0 {
                    return Ok(ExitCode::from(1));
                }
                return Ok(ExitCode::SUCCESS);
            }
            for r in &engine.rules {
                println!("{:<45} {:?}  {}", r.def.id, r.def.severity, r.def.message);
            }
            for c in engine::ENGINE_CHECKS {
                println!("{:<45} (engine)  {}", c.id, c.message);
            }
            for ws in engine.workspaces.iter().rev() {
                let versions: Vec<String> = ws
                    .versions
                    .iter()
                    .map(|(k, v)| format!("{k} {v}"))
                    .collect();
                println!(
                    "# workspace {}: module [{}], version [{}]",
                    ws.label(),
                    ws.modules.join(", "),
                    versions.join(", ")
                );
                for (id, why) in &ws.skipped {
                    println!("#   không chạy {id}: {why}");
                }
            }
        }
        Cmd::Promote(args) => {
            let PromoteArgs {
                id,
                pattern,
                message,
                not_pattern,
                fix,
                languages,
                paths,
                exclude,
                files,
                scope,
                requires,
                bad,
                good,
                warning,
                dry_run,
            } = *args;
            let engine = Engine::load(&root)?;
            let mut def = promote::new_def(id, pattern, message);
            if warning {
                def.severity = finding::Severity::Warning;
            }
            if !languages.is_empty() {
                def.languages = languages;
            }
            def.paths = paths;
            def.exclude = exclude;
            def.files = files;
            def.scope = scope;
            def.not_pattern = not_pattern;
            def.fix = fix;
            def.examples = rule::Examples { bad, good };
            for r in requires {
                let Some((k, c)) = r.split_once('=') else {
                    bail!("--requires cần dạng tên=điều-kiện, ví dụ `rails=>=6.1` (nhận `{r}`)");
                };
                def.requires
                    .insert(k.trim().to_string(), c.trim().to_string());
            }
            let outcome = promote::promote(&engine, def, dry_run, promote::Caller::User)?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
        Cmd::Complexity { path, top, min_cc } => complexity(&root, path, top, min_cc)?,
        Cmd::Refs {
            name,
            path,
            limit,
            rev,
        } => {
            let engine = Engine::load(&root)?;
            let scope = scope_of(&engine, path)?;
            println!(
                "{}",
                mcp::references_text(&engine, &name, scope.as_deref(), usize::from(limit), rev)?
            );
        }
        Cmd::Reuse {
            query,
            kind,
            path,
            limit,
        } => {
            let engine = Engine::load(&root)?;
            let scope = match path {
                Some(p) => Some(cli_relative(&engine, &p)?),
                None => None,
            };
            let mut reg = reuse::Registry::open(&engine)?;
            println!(
                "{}",
                reuse::find_reuse_text(
                    &engine,
                    &mut reg,
                    &reuse::Query {
                        text: &query,
                        kind: kind.as_deref(),
                        scope: scope.as_deref(),
                        limit: usize::from(limit),
                        exclude: None,
                        strong: false,
                    },
                )?
            );
        }
        Cmd::Context { path, sections } => {
            let want = context::Sections::parse(&sections)?;
            let engine = Engine::load(&root)?;
            let rel = cli_relative(&engine, &path)?;
            let mut reg = reuse::Registry::open(&engine)?;
            println!("{}", context::context_text(&engine, &mut reg, &rel, want)?);
        }
        Cmd::Serve => mcp::serve(&root)?,
        Cmd::Explain { command } => {
            let engine = Engine::load(&root)?;
            let cwd = std::env::current_dir()?;
            match hook::check_command(&engine, &cwd, &command) {
                Some(v) => println!(
                    "{}: [{}] {}",
                    if v.ask { "HỎI" } else { "CHẶN" },
                    v.id,
                    v.reason
                ),
                None => println!("CHO QUA: bash guard không chặn / hỏi lệnh này."),
            }
        }
        Cmd::Hook { .. }
        | Cmd::Setup { .. }
        | Cmd::Update { .. }
        | Cmd::Stats { .. }
        | Cmd::Doctor => {
            unreachable!("đã xử lý ở trên")
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Đường dẫn người dùng gõ (tương đối từ thư mục hiện tại) -> tương đối từ gốc repo.
fn cli_relative(engine: &Engine, p: &std::path::Path) -> Result<String> {
    let abs = std::env::current_dir()?.join(p);
    engine
        .relative(&abs.to_string_lossy())
        .with_context(|| format!("`{}` nằm ngoài repo {}", p.display(), engine.root.display()))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let is_pre_hook = matches!(
        cli.cmd,
        Cmd::Hook {
            event: hook::Event::PreToolUse
        }
    );
    // Panic (lỗi lập trình) cũng phải chặn ở PreToolUse: mã thoát 101 bị Claude Code coi là lỗi
    // không chặn, lệnh vẫn chạy.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(cli)))
        .unwrap_or_else(|_| Err(anyhow::anyhow!("lỗi nội bộ (panic)")));
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("aiguard: {e:#}");
            // PreToolUse lỗi thì chặn (mã 2) thay vì cho qua âm thầm; hook khác chỉ báo lỗi.
            ExitCode::from(if is_pre_hook { 2 } else { 1 })
        }
    }
}

/// `aiguard complexity`: bảng xếp hạng hàm phức tạp nhất.
fn complexity(
    root: &std::path::Path,
    path: Option<PathBuf>,
    top: usize,
    min_cc: usize,
) -> Result<()> {
    let engine = Engine::load(root)?;
    let scope = scope_of(&engine, path)?;
    let text = quality::complexity::ranking(&engine, scope.as_deref(), top, min_cc)?;
    println!("{text}");
    Ok(())
}

/// Đường dẫn CLI (tương đối từ thư mục hiện tại) -> đường dẫn trong repo; `None` = cả repo.
fn scope_of(engine: &Engine, path: Option<PathBuf>) -> Result<Option<String>> {
    let Some(p) = path else {
        return Ok(None);
    };
    let abs = std::env::current_dir()?.join(&p);
    Ok(Some(engine.relative(&abs.to_string_lossy()).with_context(
        || format!("`{}` nằm ngoài repo {}", p.display(), engine.root.display()),
    )?))
}

/// Danh sách câu hỏi review cho thay đổi (working tree, hoặc so với điểm rẽ nhánh từ `base`).
pub fn review_text(engine: &Engine, base: Option<&str>) -> anyhow::Result<String> {
    let changes = match base {
        Some(b) => engine.review_changes_range(b)?,
        None => engine.review_changes_worktree()?,
    };
    let hits = engine.review_hits(&changes);
    // Có `base` thì chỉ so các commit: thay đổi chưa commit không nằm trong danh sách này.
    let pending = match base {
        Some(_) => git::changed_files(&engine.root)?.len(),
        None => 0,
    };
    let note = if pending > 0 {
        format!(
            "\nLưu ý: {pending} file có thay đổi CHƯA commit không được xét ở đây (chỉ so commit với `base`). Gọi thêm `aiguard_review` không có `base` để xem phần đó."
        )
    } else {
        String::new()
    };
    let text = if hits.is_empty() {
        format!(
            "{} file đổi, không chạm vùng nào cần câu hỏi review.",
            changes.len()
        )
    } else {
        format!(
            "{} file đổi. Trả lời từng câu bằng cách đọc code thật; câu nào phát hiện lỗi thì sửa / báo:\n{}",
            changes.len(),
            review::report(&hits)
        )
    };
    Ok(text + &note)
}
