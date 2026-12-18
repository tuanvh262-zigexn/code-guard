//! Chạy linter thật của dự án (ccru, rubocop, eslint, ruff, golangci-lint, phpcs...) trên các file đã
//! đổi và chỉ giữ lỗi nằm trên dòng thêm / sửa, giống CI kiểu "chỉ lint phần mới". Luật regex của
//! aiguard bắt sớm lúc AI ghi file; linter thật bảo đảm đúng y như CI (cấu hình, version của dự án).
//!
//! Đầu ra được đọc theo dạng `đường/dẫn:dòng[:cột]: thông báo` (định dạng emacs / unix / concise của
//! hầu hết linter) hoặc dạng MSBuild `đường/dẫn(dòng,cột): warning|error MÃ: thông báo` của
//! `dotnet build`. Linter không chạy được, quá thời gian, hoặc thoát lỗi mà không in dòng nào đọc
//! được là lỗi, không bị coi là "sạch".

use crate::config::LinterConfig;
use crate::finding::{Finding, Severity, fingerprint};
use crate::rule::{Stage, globs};
use anyhow::{Context, Result, bail};
use globset::GlobSet;
use regex::Regex;
use std::collections::{BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// File đã đổi đưa cho linter: đường dẫn từ gốc repo và các dòng mới (`None` = cả file là mới).
pub struct Target {
    pub path: String,
    pub lines: Option<BTreeSet<usize>>,
}

pub struct Linter {
    pub cfg: LinterConfig,
    files: GlobSet,
}

impl Linter {
    pub fn compile(cfg: LinterConfig) -> Result<Self> {
        let ctx = format!("linter `{}`", cfg.name);
        if cfg.name.trim().is_empty() || cfg.run.is_empty() || cfg.files.is_empty() {
            bail!("{ctx}: cần name, run, files");
        }
        if cfg.timeout_secs == 0 {
            bail!("{ctx}: timeout_secs phải > 0");
        }
        if let Some(c) = &cfg.cwd {
            let p = Path::new(c);
            if p.is_absolute()
                || p.components()
                    .any(|x| matches!(x, std::path::Component::ParentDir))
            {
                bail!("{ctx}: cwd phải là thư mục con của repo");
            }
        }
        // `files` rỗng đã bị từ chối ở trên.
        let files = globs(&cfg.files, &ctx)?.unwrap_or_else(GlobSet::empty);
        Ok(Self { files, cfg })
    }

    pub fn runs_at(&self, stage: Stage) -> bool {
        self.cfg.stages.contains(&stage)
    }

    fn prefix(&self) -> String {
        match self.cfg.cwd.as_deref().map(|c| c.trim_end_matches('/')) {
            Some(c) if !c.is_empty() && c != "." => format!("{c}/"),
            _ => String::new(),
        }
    }

    /// Chạy linter trên `targets` (đã lọc theo `files`), trả lỗi nằm trên dòng mới.
    pub fn run(&self, root: &Path, targets: &[Target]) -> Result<Vec<Finding>> {
        let prefix = self.prefix();
        let mine: Vec<&Target> = targets
            .iter()
            .filter(|t| t.path.starts_with(&prefix))
            .filter(|t| self.files.is_match(&t.path[prefix.len()..]))
            .collect();
        if mine.is_empty() {
            return Ok(Vec::new());
        }
        // Tên file bắt đầu bằng `-` sẽ thành option của linter (`-c.x.rb` = nạp cấu hình khác).
        let rel: Vec<String> = mine
            .iter()
            .map(|t| {
                let r = &t.path[prefix.len()..];
                if r.starts_with('-') {
                    format!("./{r}")
                } else {
                    r.to_string()
                }
            })
            .collect();
        let mut argv: Vec<String> = Vec::new();
        let mut placed = false;
        for a in &self.cfg.run {
            if a == "{files}" {
                argv.extend(rel.iter().cloned());
                placed = true;
            } else {
                argv.push(a.clone());
            }
        }
        if !placed && self.cfg.append_files {
            argv.extend(rel.iter().cloned());
        }
        let dir = if prefix.is_empty() {
            root.to_path_buf()
        } else {
            root.join(prefix.trim_end_matches('/'))
        };
        let (ok, output) = run_with_timeout(
            &argv,
            &dir,
            Duration::from_secs(self.cfg.timeout_secs),
            &self.cfg.name,
        )?;
        let by_path: HashMap<&str, &Target> =
            mine.iter().map(|t| (&t.path[prefix.len()..], *t)).collect();
        let bases = self.path_bases(&dir);
        let mut matched = 0;
        let mut unmapped = Vec::new();
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for (raw, line, msg) in parse(&output) {
            let path = map_path(&raw, &bases);
            let Some(t) = by_path.get(path.as_str()) else {
                if unmapped.len() < 3 && !raw.contains(char::is_whitespace) {
                    unmapped.push(raw);
                }
                continue;
            };
            // Chỉ dòng thuộc file đang lint mới chứng tỏ linter đã chạy tới file (backtrace của
            // gem, cảnh báo của runtime cũng có dạng `file:dòng:`).
            matched += 1;
            if t.lines.as_ref().is_some_and(|l| !l.contains(&line)) {
                continue;
            }
            if !seen.insert((t.path.clone(), line, msg.clone())) {
                continue;
            }
            let text = std::fs::read_to_string(root.join(&t.path))
                .with_context(|| format!("đọc {}", t.path))?
                .lines()
                .nth(line.saturating_sub(1))
                .unwrap_or("")
                .to_string();
            let rule_id = format!("linter.{}", self.cfg.name);
            out.push(Finding {
                fingerprint: fingerprint(&rule_id, &t.path, &format!("{text}|{msg}")),
                rule_id,
                severity: Severity::Error,
                category: "lint".into(),
                file: t.path.clone(),
                line,
                snippet: text.trim().to_string(),
                message: msg,
                fix: None,
            });
        }
        if !ok && matched == 0 {
            let tail: Vec<&str> = output.lines().rev().take(15).collect();
            let tail: Vec<&str> = tail.into_iter().rev().collect();
            let hint = if unmapped.is_empty() {
                String::new()
            } else {
                format!(
                    " Đường dẫn trong đầu ra không khớp file nào đang lint ({}); linter chạy trong container thì đặt `path_prefix` là thư mục dự án trong container.",
                    unmapped.join(", ")
                )
            };
            bail!(
                "linter `{}` thoát lỗi mà không báo dòng nào thuộc file đang lint (lệnh sai, thiếu tool, Docker chưa chạy, linter crash?).{hint} Sửa `linters` trong .aiguard.yml.\n{}",
                self.cfg.name,
                tail.join("\n")
            );
        }
        Ok(out)
    }

    /// Các thư mục gốc mà đường dẫn tuyệt đối trong đầu ra có thể bắt đầu bằng (trên máy và
    /// trong container).
    fn path_bases(&self, dir: &Path) -> Vec<PathBuf> {
        let mut v = vec![dir.to_path_buf()];
        if let Ok(c) = dir.canonicalize() {
            v.push(c);
        }
        if let Some(p) = &self.cfg.path_prefix {
            v.push(PathBuf::from(p));
        }
        v
    }
}

/// Đường dẫn trong đầu ra -> đường dẫn tương đối với thư mục chạy linter.
fn map_path(raw: &str, bases: &[PathBuf]) -> String {
    let p = Path::new(raw);
    let rel = if p.is_absolute() {
        match bases.iter().find_map(|b| p.strip_prefix(b).ok()) {
            Some(r) => r.to_path_buf(),
            None => return raw.to_string(),
        }
    } else {
        p.to_path_buf()
    };
    let parts: Vec<String> = rel
        .components()
        .filter(|c| !matches!(c, std::path::Component::CurDir))
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    parts.join("/")
}

/// Chạy lệnh có giới hạn thời gian; trả (thoát 0?, stdout + stderr). Lệnh chạy trong process
/// group riêng: quá giờ thì dừng cả các tiến trình con (`bundle exec`, `docker compose exec`...),
/// và thời hạn tính cả lúc đọc hết đầu ra (tiến trình con còn giữ pipe sau khi lệnh chính thoát).
pub(crate) fn run_with_timeout(
    argv: &[String],
    dir: &Path,
    limit: Duration,
    name: &str,
) -> Result<(bool, String)> {
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("không chạy được linter `{name}` (`{}`)", argv[0]))?;
    let (tx, rx) = std::sync::mpsc::channel();
    for mut pipe in [
        Box::new(child.stdout.take().context("không mở được stdout")?) as Box<dyn Read + Send>,
        Box::new(child.stderr.take().context("không mở được stderr")?),
    ] {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = tx.send(pipe.read_to_end(&mut b).map(|_| b));
        });
    }
    drop(tx);
    let deadline = Instant::now() + limit;
    let kill = |child: &mut std::process::Child| {
        #[cfg(unix)]
        let _ = Command::new("kill")
            .args(["-KILL", &format!("-{}", child.id())])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = child.kill();
        let _ = child.wait();
    };
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if Instant::now() >= deadline {
            kill(&mut child);
            bail!("linter `{name}` chạy quá {}s, đã dừng", limit.as_secs());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut out = Vec::new();
    for _ in 0..2 {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(r) => out.extend(r.with_context(|| format!("đọc đầu ra linter `{name}`"))?),
            Err(_) => {
                kill(&mut child);
                bail!(
                    "linter `{name}` chạy quá {}s (tiến trình con còn giữ đầu ra), đã dừng",
                    limit.as_secs()
                );
            }
        }
    }
    Ok((status.success(), String::from_utf8_lossy(&out).into_owned()))
}

/// Dòng `path:line[:col]: message`, hoặc dạng MSBuild của `dotnet build` / `dotnet format`
/// `path(line[,col...]): warning|error CODE: message [project]` -> (path như linter in, line, message).
fn parse(output: &str) -> Vec<(String, usize, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    static MSBUILD: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^(?P<path>[^:\s][^:]*?):(?P<line>[0-9]+)(?::[0-9]+)?:\s*(?P<msg>\S.*)$")
            .expect("regex cố định")
    });
    // Phải có `warning` / `error` + mã lỗi sau `):` để không nhận nhầm dòng log có ngoặc. Phần
    // `[đường/dẫn/project.csproj]` cuối dòng bị bỏ.
    let msbuild = MSBUILD.get_or_init(|| {
        Regex::new(r"^(?P<path>[^(\s][^(]*?)\((?P<line>[0-9]+)(?:,[0-9]+)*\)\s*:\s*(?P<msg>(?:warning|error)\s+[A-Za-z][A-Za-z0-9_]*\s*:.*?)(?:\s+\[[^\]]+\])?$")
            .expect("regex cố định")
    });
    output
        .lines()
        .filter_map(|l| {
            let l = l.trim_end();
            let c = msbuild
                .captures(l.trim_start())
                .or_else(|| re.captures(l))?;
            let line: usize = c["line"].parse().ok()?;
            (line > 0).then(|| (c["path"].to_string(), line, c["msg"].trim().to_string()))
        })
        .collect()
}

/// Số dòng mới của từng file trong diff `-U0` (`+++ b/<path>` và `@@ -a,b +c,d @@`).
pub fn added_lines(diff: &str) -> HashMap<String, BTreeSet<usize>> {
    static HUNK: OnceLock<Regex> = OnceLock::new();
    let hunk = HUNK.get_or_init(|| {
        Regex::new(r"^@@ [^+]*\+(?P<s>[0-9]+)(?:,(?P<n>[0-9]+))? @@").expect("regex cố định")
    });
    let mut out: HashMap<String, BTreeSet<usize>> = HashMap::new();
    let mut cur: Option<String> = None;
    // `+++` chỉ là header khi ngay sau dòng `--- `; dòng code thêm mới có nội dung `++ x` cũng
    // hiện thành `+++ x`.
    let mut after_minus = false;
    for l in diff.lines() {
        if after_minus && let Some(p) = l.strip_prefix("+++ ") {
            // Đường dẫn có khoảng trắng: git thêm TAB ở cuối header.
            cur = p
                .trim_end_matches('\t')
                .strip_prefix("b/")
                .map(str::to_string);
            if let Some(c) = &cur {
                out.entry(c.clone()).or_default();
            }
        } else if let (Some(c), Some(h)) = (&cur, hunk.captures(l)) {
            let s: usize = h["s"].parse().unwrap_or(0);
            let n: usize = h.name("n").map_or(1, |m| m.as_str().parse().unwrap_or(0));
            out.entry(c.clone()).or_default().extend(s..s + n);
        }
        after_minus = l.starts_with("--- ");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (đường dẫn đã ánh xạ, dòng) của các dòng đọc được.
    fn mapped(out: &str, bases: &[&str]) -> Vec<(String, usize)> {
        let bases: Vec<PathBuf> = bases.iter().map(PathBuf::from).collect();
        parse(out)
            .into_iter()
            .map(|(p, l, _)| (map_path(&p, &bases), l))
            .collect()
    }

    #[test]
    fn doc_dau_ra_dang_file_dong_va_anh_xa_duong_dan() {
        let out = "app/a.rb:3:5: C: Style/AndOr: Use && instead of and.\n  x and y\n    ^^^\n./app/b.js:10: E: ConstLet: const/let\n/repo/app/c.rb:7:1: W: x\n/var/www/app/current/app/d.rb:2:1: C: y\napp/e f.rb:4:1: C: z\n/usr/lib/ruby/gems/x.rb:12:in `require'\nccru: done\n";
        assert_eq!(
            mapped(out, &["/repo", "/var/www/app/current"]),
            [
                ("app/a.rb", 3),
                ("app/b.js", 10),
                ("app/c.rb", 7),
                ("app/d.rb", 2),
                ("app/e f.rb", 4),
                // Ngoài mọi thư mục gốc: giữ nguyên, sẽ không khớp file nào đang lint.
                ("/usr/lib/ruby/gems/x.rb", 12),
            ]
            .map(|(p, l)| (p.to_string(), l))
        );
        // Thư mục gốc có `/` cuối (`root.join("")`) vẫn bỏ được tiền tố.
        assert_eq!(
            mapped("/r/a.rb:2:1: W: x\n", &["/r/"]),
            [("a.rb".to_string(), 2)]
        );
    }

    /// Đầu ra thật của ccru 0.1.7 + RuboCop 0.35.1 (Ruby 2.1) với `.rubocop.yml` của một dự án Rails.
    #[test]
    fn doc_dau_ra_that_cua_ccru() {
        let out = "[START] 2026-12-17 02:31:47\n\napp/models/a.rb:3:10: C: Style/AndOr: Style/AndOr: Use `&&` instead of `and`.\n    if x and true\n         ^^^\napp/models/a.rb:6:11: C: Style/HashSyntax: Style/HashSyntax: Use the new Ruby 1.9 hash syntax.\n    h = { :a => 1 }\n          ^^^^^\napp/assets/javascripts/a.js:2:1: E: ArrowFunctions: Arrow functions (ES6) are not allowed. Use function() syntax instead.\nconst b = () => 2;\n\napp/views/a.html.erb:1:1: W: BadOutputSpacing: <%= your_code %> for better readability\n<%=foo%>\n\napp/views/a.html.erb:2:1: E: BadCommentFormat: Use <%# comment %> instead of <% # comment %> for ERB comments\n<% # c %>\n";
        let got: Vec<(String, usize)> = mapped(out, &["/w"])
            .into_iter()
            .filter(|(p, _)| p.starts_with("app/"))
            .collect();
        assert_eq!(
            got,
            [
                ("app/models/a.rb", 3),
                ("app/models/a.rb", 6),
                ("app/assets/javascripts/a.js", 2),
                ("app/views/a.html.erb", 1),
                ("app/views/a.html.erb", 2),
            ]
            .map(|(p, l)| (p.to_string(), l))
        );
    }

    #[test]
    fn doc_dau_ra_dang_msbuild_cua_dotnet() {
        let out = "  Determining projects to restore...\n/w/src/Api/Controllers/UsersController.cs(42,17): warning CS0168: The variable 'ex' is declared but never used [/w/src/Api/Api.csproj]\n/w/src/Api/Program.cs(7,1): error CS1002: ; expected [/w/src/Api/Api.csproj]\nsrc/Api/Startup.cs(3,5,3,20): warning CA2254: The logging message template should not vary between calls\n/w/src/Api/Program.cs(7,1): error WHITESPACE: Fix whitespace formatting. Replace 2 characters with '\\s'. [/w/src/Api/Api.csproj]\nBuild FAILED.\nTime Elapsed 00:00:03.12\nLog(1): not a diagnostic\n";
        let got = parse(out);
        assert_eq!(
            got.iter()
                .map(|(p, l, _)| (map_path(p, &[PathBuf::from("/w")]), *l))
                .collect::<Vec<_>>(),
            [
                ("src/Api/Controllers/UsersController.cs", 42),
                ("src/Api/Program.cs", 7),
                ("src/Api/Startup.cs", 3),
                ("src/Api/Program.cs", 7),
            ]
            .map(|(p, l)| (p.to_string(), l))
        );
        assert_eq!(
            got[0].2,
            "warning CS0168: The variable 'ex' is declared but never used"
        );
        // Dạng `file:dòng:` cũ vẫn đọc được bên cạnh dạng MSBuild.
        assert_eq!(parse("a.rb:3:1: C: x\n").len(), 1);
    }

    #[test]
    fn doc_dau_ra_clippy_message_format_short() {
        // Đầu ra thật của `cargo clippy --quiet --all-targets --message-format=short`.
        let out = "src/main.rs:2:9: warning: unused variable: `x`: help: if this is intentional, prefix it with an underscore: `_x`\nsrc/main.rs:4:8: warning: length comparison to zero: help: using `is_empty` is clearer and more explicit: `v.is_empty()`\n";
        let got = parse(out);
        assert_eq!(
            got.iter()
                .map(|(p, l, _)| (p.as_str(), *l))
                .collect::<Vec<_>>(),
            [("src/main.rs", 2), ("src/main.rs", 4)]
        );
        assert!(got[0].2.starts_with("warning: unused variable"));
    }

    #[test]
    fn dong_moi_tu_diff_u0() {
        let diff = "diff --git a/a.rb b/a.rb\n--- a/a.rb\n+++ b/a.rb\n@@ -3,0 +4,3 @@\n+x\n+++ y\n+z\n@@ -9 +11 @@\n-a\n+b\n@@ -20,3 +22,0 @@\n-c\n--- a/d.rb\n+++ /dev/null\n--- a/e f.rb\t\n+++ b/e f.rb\t\n@@ -1 +1 @@\n-p\n+q\n";
        let m = added_lines(diff);
        // Dòng code `++ y` thêm mới không bị hiểu thành header.
        assert_eq!(m["a.rb"], BTreeSet::from([4, 5, 6, 11]));
        assert!(!m.contains_key("d.rb"));
        assert_eq!(m["e f.rb"], BTreeSet::from([1]));
    }
}
