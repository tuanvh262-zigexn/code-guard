mod baseline;
mod bash;
mod config;
mod engine;
mod finding;
mod git;
mod hook;
mod init;
mod lang;
mod mcp;
mod promote;
mod report;
mod rule;
mod version;

use anyhow::{Context, Result};
use baseline::Baseline;
use clap::{Parser, Subcommand};
use engine::Engine;
use finding::has_errors;
use rule::Stage;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "codeguard",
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
    /// Tạo .codeguard.yml, luật dự án, cắm hook + MCP vào Claude Code.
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
        #[arg(long)]
        all: bool,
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
    /// Khoá nợ hiện tại vào baseline. Chỉ cho co lại, trừ khi có --allow-grow.
    Baseline {
        #[arg(long)]
        allow_grow: bool,
    },
    /// Liệt kê luật; --test kiểm tra ví dụ bad/good của mọi luật.
    Rules {
        #[arg(long)]
        test: bool,
    },
    /// Thêm luật vào .codeguard/rules/promoted.yml từ lỗi bắt được khi review.
    Promote {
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
        /// Ví dụ dòng vi phạm (lặp lại được, bắt buộc ít nhất 1).
        #[arg(long = "bad", required = true)]
        bad: Vec<String>,
        #[arg(long = "good")]
        good: Vec<String>,
        #[arg(long)]
        warning: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Hook cho Claude Code (đọc JSON từ stdin).
    Hook {
        #[arg(value_enum)]
        event: hook::Event,
    },
    /// Chạy MCP server qua stdio.
    Serve,
}

fn resolve_root(arg: Option<PathBuf>) -> Result<PathBuf> {
    let dir = match arg {
        Some(p) => p,
        None => std::env::current_dir()?,
    };
    Ok(git::toplevel(&dir).unwrap_or(dir))
}

fn print_findings(findings: &[finding::Finding], json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(findings)?);
    } else {
        print!("{}", report::human(findings));
    }
    Ok(())
}

fn run(cli: Cli) -> Result<ExitCode> {
    // Hook tự xác định gốc repo theo `cwd` trong JSON của Claude Code.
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
                "Xong. Chạy `codeguard audit` để xem hiện trạng, rồi `codeguard baseline` để khoá nợ cũ."
            );
        }
        Cmd::Check { staged, all, json } => {
            let engine = Engine::load(&root)?;
            let findings = if staged {
                engine.check_staged()?
            } else if all {
                engine.check_all()?
            } else {
                engine.check_changed(Stage::Ci)?
            };
            print_findings(&findings, json)?;
            if has_errors(&findings) {
                return Ok(ExitCode::from(1));
            }
        }
        Cmd::Audit { json, limit } => {
            let engine = Engine::load(&root)?;
            let findings = engine.scan_all(Stage::Ci);
            if json {
                print_findings(&findings, true)?;
            } else {
                print!("{}", report::summary(&findings));
                if limit > 0 && !findings.is_empty() {
                    println!();
                    print!("{}", report::human(&findings[..findings.len().min(limit)]));
                }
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
            let findings = engine.scan_all(Stage::Ci);
            let path = engine.baseline_path();
            let old = Baseline::load(&path)?;
            let resolved = old
                .as_ref()
                .map(|b| b.resolved_count(&findings))
                .unwrap_or(0);
            let b = Baseline::ratchet(old.as_ref(), &findings, allow_grow)?;
            b.save(&path)?;
            println!(
                "Đã ghi {} ({} vi phạm, {} mục cũ đã được sửa).",
                path.display(),
                findings.len(),
                resolved
            );
        }
        Cmd::Rules { test } => {
            let engine = Engine::load(&root)?;
            let mut failed = 0;
            for r in &engine.rules {
                if test {
                    if let Err(e) = r.verify_examples() {
                        eprintln!("✗ {e:#}");
                        failed += 1;
                    }
                } else {
                    println!("{:<45} {:?}  {}", r.def.id, r.def.severity, r.def.message);
                }
            }
            if !test {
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
                }
                for ws in &engine.workspaces {
                    for (id, why) in &ws.skipped {
                        println!("{id:<45} (không chạy ở {}: {why})", ws.label());
                    }
                }
            }
            if test {
                println!("{} luật, {} lỗi ví dụ.", engine.rules.len(), failed);
                if failed > 0 {
                    return Ok(ExitCode::from(1));
                }
            }
        }
        Cmd::Promote {
            id,
            pattern,
            message,
            not_pattern,
            fix,
            languages,
            bad,
            good,
            warning,
            dry_run,
        } => {
            let engine = Engine::load(&root)?;
            let args = serde_json::json!({
                "id": id, "pattern": pattern, "message": message, "not_pattern": not_pattern, "fix": fix,
                "languages": languages, "bad_examples": bad, "good_examples": good,
                "severity": if warning { "warning" } else { "error" },
            });
            let mut args = args;
            args.as_object_mut()
                .expect("object")
                .retain(|_, v| !v.is_null());
            let outcome = promote::promote(&engine, mcp::rule_def_from_args(&args)?, dry_run)?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
        Cmd::Serve => mcp::serve(&root)?,
        Cmd::Hook { .. } => unreachable!("đã xử lý ở trên"),
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let is_pre_hook = matches!(
        cli.cmd,
        Cmd::Hook {
            event: hook::Event::PreToolUse
        }
    );
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("codeguard: {e:#}");
            // PreToolUse lỗi thì chặn (mã 2) thay vì cho qua âm thầm; hook khác chỉ báo lỗi.
            ExitCode::from(if is_pre_hook { 2 } else { 1 })
        }
    }
}
