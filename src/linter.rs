//! Chạy linter thật của dự án (ccru, rubocop, eslint, ruff, golangci-lint, phpcs...) trên các file đã
//! đổi và chỉ giữ lỗi nằm trên dòng thêm / sửa, giống CI kiểu "chỉ lint phần mới". Luật regex của
//! codeguard bắt sớm lúc AI ghi file; linter thật bảo đảm đúng y như CI (cấu hình, version của dự án).
//!
//! Đầu ra được đọc theo dạng `đường/dẫn:dòng[:cột]: thông báo` (định dạng emacs / unix / concise của
//! hầu hết linter; đường dẫn không chứa khoảng trắng). Linter không chạy được, quá thời gian, hoặc thoát lỗi mà không in dòng nào đọc
//! được là lỗi, không bị coi là "sạch".

use crate::config::LinterConfig;
use crate::finding::{Finding, Severity, fingerprint};
use crate::rule::Stage;
use anyhow::{Context, Result, bail};
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use std::collections::{BTreeSet, HashMap};
use std::io::Read;
use std::path::Path;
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
        let mut b = GlobSetBuilder::new();
        for g in &cfg.files {
            b.add(Glob::new(g).with_context(|| format!("{ctx}: glob sai `{g}`"))?);
        }
        Ok(Self {
            files: b.build()?,
            cfg,
        })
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
        let rel: Vec<String> = mine
            .iter()
            .map(|t| t.path[prefix.len()..].to_string())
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
        let dir = root.join(prefix.trim_end_matches('/'));
        let (ok, output) = run_with_timeout(
            &argv,
            &dir,
            Duration::from_secs(self.cfg.timeout_secs),
            &self.cfg.name,
        )?;
        let by_path: HashMap<&str, &Target> =
            mine.iter().map(|t| (&t.path[prefix.len()..], *t)).collect();
        let mut parsed = 0;
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for (path, line, msg) in parse(&output, &dir) {
            parsed += 1;
            let Some(t) = by_path.get(path.as_str()) else {
                continue;
            };
            if t.lines.as_ref().is_some_and(|l| !l.contains(&line)) {
                continue;
            }
            if !seen.insert((t.path.clone(), line, msg.clone())) {
                continue;
            }
            let text = std::fs::read_to_string(root.join(&t.path))
                .ok()
                .and_then(|s| s.lines().nth(line.saturating_sub(1)).map(str::to_string))
                .unwrap_or_default();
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
        if !ok && parsed == 0 {
            let tail: Vec<&str> = output.lines().rev().take(15).collect();
            let tail: Vec<&str> = tail.into_iter().rev().collect();
            bail!(
                "linter `{}` thoát lỗi mà không in lỗi dạng `file:dòng:` (lệnh sai, thiếu tool, Docker chưa chạy?). Sửa `linters` trong .codeguard.yml.\n{}",
                self.cfg.name,
                tail.join("\n")
            );
        }
        Ok(out)
    }
}

/// Chạy lệnh có giới hạn thời gian; trả (thoát 0?, stdout + stderr).
fn run_with_timeout(
    argv: &[String],
    dir: &Path,
    limit: Duration,
    name: &str,
) -> Result<(bool, String)> {
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("không chạy được linter `{name}` (`{}`)", argv[0]))?;
    let mut so = child.stdout.take().context("không mở được stdout")?;
    let mut se = child.stderr.take().context("không mở được stderr")?;
    let t1 = std::thread::spawn(move || {
        let mut b = Vec::new();
        so.read_to_end(&mut b).map(|_| b)
    });
    let t2 = std::thread::spawn(move || {
        let mut b = Vec::new();
        se.read_to_end(&mut b).map(|_| b)
    });
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            bail!("linter `{name}` chạy quá {}s, đã dừng", limit.as_secs());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut out = t1.join().map_err(|_| anyhow::anyhow!("đọc stdout lỗi"))??;
    out.extend(t2.join().map_err(|_| anyhow::anyhow!("đọc stderr lỗi"))??);
    Ok((status.success(), String::from_utf8_lossy(&out).into_owned()))
}

/// Dòng `path:line[:col]: message` -> (path tương đối với `dir`, line, message).
fn parse(output: &str, dir: &Path) -> Vec<(String, usize, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"^(?P<path>[^:\s]+):(?P<line>[0-9]+)(?::[0-9]+)?:\s*(?P<msg>\S.*)$")
            .expect("regex cố định")
    });
    let dir_s = dir.to_string_lossy().to_string();
    output
        .lines()
        .filter_map(|l| {
            let c = re.captures(l.trim_end())?;
            let mut path = c["path"].trim().to_string();
            if let Some(rest) = path.strip_prefix(&format!("{dir_s}/")) {
                path = rest.to_string();
            }
            while let Some(rest) = path.strip_prefix("./") {
                path = rest.to_string();
            }
            let line: usize = c["line"].parse().ok()?;
            (line > 0).then(|| (path, line, c["msg"].trim().to_string()))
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
    for l in diff.lines() {
        if let Some(p) = l.strip_prefix("+++ ") {
            cur = p.strip_prefix("b/").map(str::to_string);
            if let Some(c) = &cur {
                out.entry(c.clone()).or_default();
            }
        } else if let (Some(c), Some(h)) = (&cur, hunk.captures(l)) {
            let s: usize = h["s"].parse().unwrap_or(0);
            let n: usize = h.name("n").map_or(1, |m| m.as_str().parse().unwrap_or(0));
            out.entry(c.clone()).or_default().extend(s..s + n);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doc_dau_ra_dang_file_dong() {
        let out = "[START] 2026\napp/a.rb:3:5: C: Style/AndOr: Use && instead of and.\n  x and y\n    ^^^\n./app/b.js:10: E: ConstLet: const/let\n/repo/app/c.rb:7:1: W: x\nccru: done\n";
        let got = parse(out, Path::new("/repo"));
        assert_eq!(
            got.iter()
                .map(|(p, l, _)| (p.as_str(), *l))
                .collect::<Vec<_>>(),
            vec![("app/a.rb", 3), ("app/b.js", 10), ("app/c.rb", 7)]
        );
        assert!(got[0].2.contains("Style/AndOr"));
    }

    /// Đầu ra thật của ccru 0.1.7 + RuboCop 0.35.1 (Ruby 2.1) với `.rubocop.yml` của một dự án Rails.
    #[test]
    fn doc_dau_ra_that_cua_ccru() {
        let out = "[START] 2026-12-17 02:31:47\n\napp/models/a.rb:3:10: C: Style/AndOr: Style/AndOr: Use `&&` instead of `and`.\n    if x and true\n         ^^^\napp/models/a.rb:6:11: C: Style/HashSyntax: Style/HashSyntax: Use the new Ruby 1.9 hash syntax.\n    h = { :a => 1 }\n          ^^^^^\napp/assets/javascripts/a.js:2:1: E: ArrowFunctions: Arrow functions (ES6) are not allowed. Use function() syntax instead.\nconst b = () => 2;\n\napp/views/a.html.erb:1:1: W: BadOutputSpacing: <%= your_code %> for better readability\n<%=foo%>\n\napp/views/a.html.erb:2:1: E: BadCommentFormat: Use <%# comment %> instead of <% # comment %> for ERB comments\n<% # c %>\n";
        let got: Vec<(String, usize)> = parse(out, Path::new("/w"))
            .into_iter()
            .map(|(p, l, _)| (p, l))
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
    fn dong_moi_tu_diff_u0() {
        let diff = "diff --git a/a.rb b/a.rb\n--- a/a.rb\n+++ b/a.rb\n@@ -3,0 +4,2 @@\n+x\n+y\n@@ -9 +11 @@\n-a\n+b\n@@ -20,3 +22,0 @@\n-c\n--- a/d.rb\n+++ /dev/null\n";
        let m = added_lines(diff);
        assert_eq!(m["a.rb"], BTreeSet::from([4, 5, 11]));
        assert!(!m.contains_key("d.rb"));
    }
}
