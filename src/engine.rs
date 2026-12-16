//! Nạp cấu hình + luật, quét nội dung, và tính vi phạm mới so với git / baseline.

use crate::config::{Config, Level};
use crate::finding::{Finding, Severity, fingerprint, subtract};
use crate::lang::{self, Analyzer, SourceFile};
use crate::rule::{self, Rule, Stage};
use crate::{baseline::Baseline, git};
use anyhow::{Context, Result, bail};
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub struct Engine {
    pub root: PathBuf,
    pub cfg: Config,
    /// Mọi luật đã nạp (chung + module của mọi workspace + luật dự án).
    pub rules: Vec<Rule>,
    /// Xếp theo độ sâu giảm dần; phần tử cuối là gốc repo (`path` rỗng).
    pub workspaces: Vec<Workspace>,
    ignore: GlobSet,
    protected: GlobSet,
    analyzers: Vec<(&'static str, Box<dyn Analyzer>)>,
}

/// Phạm vi luật của một thư mục: module ngôn ngữ, version và các luật đang chạy.
pub struct Workspace {
    /// Rỗng = gốc repo.
    pub path: String,
    pub modules: Vec<&'static str>,
    pub versions: BTreeMap<String, String>,
    /// Chỉ số trong `Engine::rules` của các luật chạy ở workspace này.
    active: Vec<usize>,
    /// Luật không chạy vì version không khớp / chưa biết: (id, lý do).
    pub skipped: Vec<(String, String)>,
}

impl Workspace {
    pub fn label(&self) -> &str {
        if self.path.is_empty() {
            "(gốc)"
        } else {
            &self.path
        }
    }

    fn contains(&self, rel: &str) -> bool {
        self.path.is_empty()
            || rel == self.path
            || rel
                .strip_prefix(&self.path)
                .is_some_and(|r| r.starts_with('/'))
    }
}

fn resolve_modules(ids: Option<&Vec<String>>) -> Result<Vec<&'static lang::Module>> {
    match ids {
        None => Ok(lang::modules().to_vec()),
        Some(ids) => ids
            .iter()
            .map(|id| {
                lang::module(id).with_context(|| {
                    let have: Vec<_> = lang::modules().iter().map(|m| m.id).collect();
                    format!(
                        "module ngôn ngữ `{id}` không có trong bản build (có: {})",
                        have.join(", ")
                    )
                })
            })
            .collect(),
    }
}

fn normalize_ws_path(raw: &str) -> Result<String> {
    let p = raw
        .trim()
        .trim_start_matches("./")
        .trim_matches('/')
        .to_string();
    if p.is_empty()
        || p.starts_with('/')
        || p.split('/')
            .any(|seg| seg == ".." || seg == "." || seg.is_empty())
    {
        bail!(
            "workspaces: path không hợp lệ `{raw}` (cần đường dẫn tương đối trong repo, ví dụ `backend`)"
        );
    }
    Ok(p)
}

fn build_globs(patterns: &[String], what: &str) -> Result<GlobSet> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        b.add(Glob::new(p).with_context(|| format!("{what}: glob sai `{p}`"))?);
    }
    Ok(b.build()?)
}

/// `codeguard-allow <rule-id> -- <lý do>`: bắt buộc có lý do, nếu không thì không có hiệu lực.
fn allow_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"codeguard-allow\s+([\w.*-]+)\s+--\s+\S.{2,}").expect("regex hằng")
    })
}

fn suppressed(rule_id: &str, line: &str) -> bool {
    allow_re().captures_iter(line).any(|c| {
        let id = &c[1];
        id == rule_id || id.strip_suffix('*').is_some_and(|p| rule_id.starts_with(p))
    })
}

impl Engine {
    pub fn load(root: &Path) -> Result<Self> {
        Self::load_with(root, Config::load(root)?)
    }

    pub fn load_with(root: &Path, cfg: Config) -> Result<Self> {
        // (path, module, version) của từng workspace; gốc luôn có.
        let mut specs = vec![(
            String::new(),
            resolve_modules(cfg.languages.as_ref())?,
            cfg.versions.clone(),
        )];
        for w in &cfg.workspaces {
            let path = normalize_ws_path(&w.path)?;
            if specs.iter().any(|(p, _, _)| *p == path) {
                bail!("workspaces: trùng path `{path}`");
            }
            let modules = resolve_modules(w.languages.as_ref().or(cfg.languages.as_ref()))
                .with_context(|| format!("workspace `{path}`"))?;
            let mut versions = cfg.versions.clone();
            versions.extend(w.versions.clone());
            specs.push((path, modules, versions));
        }

        let mut used: Vec<&'static lang::Module> = Vec::new();
        for (_, ms, _) in &specs {
            for m in ms {
                if !used.iter().any(|u| u.id == m.id) {
                    used.push(m);
                }
            }
        }
        let mut rules = rule::parse_file(lang::UNIVERSAL_RULES, "universal")?;
        for m in &used {
            rules.extend(rule::parse_file(m.rules, m.id)?);
        }
        let dir = root.join(&cfg.rules_dir);
        if dir.is_dir() {
            let mut files: Vec<_> = std::fs::read_dir(&dir)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|e| e == "yml" || e == "yaml"))
                .collect();
            files.sort();
            for f in files {
                let origin = f
                    .strip_prefix(root)
                    .unwrap_or(&f)
                    .to_string_lossy()
                    .into_owned();
                rules.extend(rule::parse_file(&std::fs::read_to_string(&f)?, &origin)?);
            }
        }
        let mut seen = std::collections::HashMap::new();
        for r in &rules {
            if let Some(prev) = seen.insert(r.def.id.clone(), r.origin.clone()) {
                bail!("trùng id luật `{}` ở {} và {}", r.def.id, prev, r.origin);
            }
        }
        // Áp mức trong config: off bỏ luật, warning/error ghi đè.
        rules.retain(|r| cfg.level_for(&r.def.id) != Some(Level::Off));
        for r in &mut rules {
            match cfg.level_for(&r.def.id) {
                Some(Level::Warning) => r.def.severity = Severity::Warning,
                Some(Level::Error) => r.def.severity = Severity::Error,
                _ => {}
            }
        }

        let mut workspaces = Vec::new();
        for (path, modules, versions) in specs {
            let ids: Vec<&'static str> = modules.iter().map(|m| m.id).collect();
            let (mut active, mut skipped) = (Vec::new(), Vec::new());
            for (i, r) in rules.iter().enumerate() {
                // Luật của module chỉ chạy ở workspace bật module đó.
                if lang::module(&r.origin).is_some() && !ids.contains(&r.origin.as_str()) {
                    continue;
                }
                match r
                    .version_gap(&versions)
                    .with_context(|| format!("workspace `{path}`"))?
                {
                    None => active.push(i),
                    Some(why) => skipped.push((r.def.id.clone(), why)),
                }
            }
            workspaces.push(Workspace {
                path,
                modules: ids,
                versions,
                active,
                skipped,
            });
        }
        workspaces.sort_by_key(|w| std::cmp::Reverse(w.path.len()));

        let ignore = build_globs(&cfg.ignore, "ignore")?;
        let protected = build_globs(&cfg.protected_paths, "protected_paths")?;
        Ok(Self {
            root: root.to_path_buf(),
            cfg,
            rules,
            workspaces,
            ignore,
            protected,
            analyzers: used
                .iter()
                .flat_map(|m| (m.analyzers)().into_iter().map(move |a| (m.id, a)))
                .collect(),
        })
    }

    /// Workspace sâu nhất chứa file.
    pub fn workspace_of(&self, rel: &str) -> &Workspace {
        self.workspaces
            .iter()
            .find(|w| w.contains(rel))
            .expect("workspace gốc chứa mọi file")
    }

    /// Luật đang chạy cho file `rel` (theo workspace của nó).
    pub fn active_rules(&self, rel: &str) -> Vec<&Rule> {
        self.workspace_of(rel)
            .active
            .iter()
            .map(|i| &self.rules[*i])
            .collect()
    }

    pub fn is_ignored(&self, rel: &str) -> bool {
        self.ignore.is_match(rel)
    }

    pub fn is_protected(&self, rel: &str) -> bool {
        self.protected.is_match(rel)
    }

    /// Đường dẫn tương đối trong repo; `None` nếu nằm ngoài repo.
    pub fn relative(&self, path: &str) -> Option<String> {
        let p = Path::new(path);
        let rel = if p.is_absolute() {
            let canon_root = self
                .root
                .canonicalize()
                .unwrap_or_else(|_| self.root.clone());
            match p.strip_prefix(&self.root) {
                Ok(r) => r.to_path_buf(),
                Err(_) => p.strip_prefix(&canon_root).ok()?.to_path_buf(),
            }
        } else {
            p.to_path_buf()
        };
        let s = rel.to_string_lossy().replace('\\', "/");
        let s = s.trim_start_matches("./").to_string();
        (!s.starts_with("../")).then_some(s)
    }

    /// Quét một nội dung theo đường dẫn (file có thể chưa tồn tại trên đĩa).
    pub fn scan_text(&self, rel: &str, text: &str, stage: Stage) -> Vec<Finding> {
        let mut out = self.scan_with(&self.active_rules(rel), rel, text, stage);
        let (Some(language), false) = (lang::detect(rel), self.is_ignored(rel)) else {
            return out;
        };
        let ws = self.workspace_of(rel);
        let file = SourceFile {
            rel_path: rel,
            text,
            lang: language,
            is_test: language.is_test_file(rel),
        };
        for (module, a) in &self.analyzers {
            if ws.modules.contains(module) && a.language() == language.id {
                out.extend(a.analyze(&file));
            }
        }
        out
    }

    /// Quét bằng một tập luật cho trước (chỉ luật regex).
    pub fn scan_with(&self, rules: &[&Rule], rel: &str, text: &str, stage: Stage) -> Vec<Finding> {
        let Some(language) = lang::detect(rel) else {
            return Vec::new();
        };
        if self.is_ignored(rel) {
            return Vec::new();
        }
        let is_test = language.is_test_file(rel);
        let active: Vec<&Rule> = rules
            .iter()
            .copied()
            .filter(|r| r.applies_to(rel, language, is_test, stage))
            .collect();
        let lines: Vec<&str> = text.lines().collect();
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let is_comment = language.is_comment_line(line);
            for r in &active {
                if !r.matches_line(line, is_comment) {
                    continue;
                }
                let prev = if i > 0 { lines[i - 1] } else { "" };
                if suppressed(&r.def.id, line) || suppressed(&r.def.id, prev) {
                    continue;
                }
                let snippet: String = line.trim().chars().take(160).collect();
                out.push(Finding {
                    rule_id: r.def.id.clone(),
                    severity: r.def.severity,
                    category: r.def.category.clone(),
                    file: rel.to_string(),
                    line: i + 1,
                    fingerprint: fingerprint(&r.def.id, rel, line),
                    snippet,
                    message: r.def.message.clone(),
                    fix: r.def.fix.clone(),
                });
            }
        }
        out
    }

    /// Đọc file trên đĩa; `None` nếu không phải file văn bản cần quét (nhị phân, quá lớn, không có).
    pub fn read_source(&self, rel: &str) -> Option<String> {
        let path = self.root.join(rel);
        let meta = std::fs::metadata(&path).ok()?;
        if !meta.is_file() || meta.len() > self.cfg.max_file_bytes || lang::detect(rel).is_none() {
            return None;
        }
        std::fs::read_to_string(path).ok()
    }

    /// Mọi file trong repo không bị bỏ qua (tôn trọng .gitignore và `ignore`).
    pub fn all_files(&self) -> Vec<String> {
        let mut files: Vec<String> = ignore::WalkBuilder::new(&self.root)
            .hidden(false)
            .filter_entry(|e| e.file_name() != ".git")
            .build()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_some_and(|t| t.is_file()))
            .filter_map(|e| self.relative(&e.path().to_string_lossy()))
            .filter(|rel| !self.is_ignored(rel))
            .collect();
        files.sort();
        files
    }

    /// File nguồn (ngôn ngữ nhận diện được).
    pub fn source_files(&self) -> Vec<String> {
        self.all_files()
            .into_iter()
            .filter(|rel| lang::detect(rel).is_some())
            .collect()
    }

    pub fn scan_all(&self, stage: Stage) -> Vec<Finding> {
        self.source_files()
            .iter()
            .filter_map(|rel| {
                self.read_source(rel)
                    .map(|t| self.scan_text(rel, &t, stage))
            })
            .flatten()
            .collect()
    }

    pub fn scan_all_with(&self, rules: &[&Rule], stage: Stage) -> Vec<Finding> {
        self.source_files()
            .iter()
            .filter_map(|rel| {
                self.read_source(rel)
                    .map(|t| self.scan_with(rules, rel, &t, stage))
            })
            .flatten()
            .collect()
    }

    /// Vi phạm mới trong một file: bản hiện tại trừ bản trước (multiset theo vân tay).
    pub fn delta(
        &self,
        rel: &str,
        current: &str,
        previous: Option<&str>,
        stage: Stage,
    ) -> Vec<Finding> {
        let now = self.scan_text(rel, current, stage);
        match previous {
            Some(prev) => subtract(now, &self.scan_text(rel, prev, stage)),
            None => now,
        }
    }

    /// Vi phạm mới trong các file đã đổi so với HEAD (working tree).
    pub fn check_changed(&self, stage: Stage) -> Result<Vec<Finding>> {
        let mut out = Vec::new();
        for rel in git::changed_files(&self.root)? {
            if let Some(text) = self.read_source(&rel) {
                out.extend(self.delta(
                    &rel,
                    &text,
                    git::head_content(&self.root, &rel).as_deref(),
                    stage,
                ));
            }
        }
        Ok(out)
    }

    /// Vi phạm mới trong các file đã stage so với HEAD.
    pub fn check_staged(&self) -> Result<Vec<Finding>> {
        let mut out = Vec::new();
        for rel in git::staged_files(&self.root)? {
            if lang::detect(&rel).is_none() {
                continue;
            }
            let Some(text) = git::staged_content(&self.root, &rel) else {
                continue;
            };
            out.extend(self.delta(
                &rel,
                &text,
                git::head_content(&self.root, &rel).as_deref(),
                Stage::Commit,
            ));
        }
        Ok(out)
    }

    pub fn baseline_path(&self) -> PathBuf {
        self.root.join(&self.cfg.baseline)
    }

    /// Toàn repo trừ baseline (nếu có).
    pub fn check_all(&self) -> Result<Vec<Finding>> {
        let all = self.scan_all(Stage::Ci);
        Ok(match Baseline::load(&self.baseline_path())? {
            Some(b) => b.new_findings(all),
            None => all,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine() -> (tempfile::TempDir, Engine) {
        let dir = tempfile::tempdir().unwrap();
        let e = Engine::load(dir.path()).unwrap();
        (dir, e)
    }

    #[test]
    fn bat_vi_pham_va_bo_qua_comment() {
        let (_d, e) = engine();
        let f = e.scan_text(
            "app/a.rb",
            "x = foo rescue nil\n# x rescue nil\n",
            Stage::Ci,
        );
        let ids: Vec<_> = f.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(ids, vec!["ruby.rescue-nil"]);
        assert_eq!(f[0].line, 1);
    }

    #[test]
    fn allow_can_ly_do() {
        let (_d, e) = engine();
        let ok =
            "# codeguard-allow ruby.rescue-nil -- giá trị tuỳ chọn từ API cũ\nx = foo rescue nil\n";
        assert!(
            e.scan_text("a.rb", ok, Stage::Ci)
                .iter()
                .all(|f| f.rule_id != "ruby.rescue-nil")
        );
        let no_reason = "x = foo rescue nil # codeguard-allow ruby.rescue-nil\n";
        assert!(
            e.scan_text("a.rb", no_reason, Stage::Ci)
                .iter()
                .any(|f| f.rule_id == "ruby.rescue-nil")
        );
    }

    #[test]
    fn luat_chi_chay_dung_stage_va_loai_file() {
        let (_d, e) = engine();
        let allow = "# codeguard-allow x -- lý do dài\n";
        assert!(
            e.scan_text("a.rb", allow, Stage::Edit)
                .iter()
                .any(|f| f.rule_id == "universal.bypass.codeguard-allow")
        );
        assert!(e.scan_text("a.rb", allow, Stage::Commit).is_empty());
        assert!(
            e.scan_text("app/a.rb", "  xit 'x' do\n", Stage::Ci)
                .is_empty()
        );
        assert!(
            !e.scan_text("spec/a_spec.rb", "  xit 'x' do\n", Stage::Ci)
                .is_empty()
        );
    }

    #[test]
    fn delta_chi_lay_vi_pham_moi() {
        let (_d, e) = engine();
        let old = "a = x rescue nil\nb = 1\n";
        let new = "c = 0\na = x rescue nil\nb = y rescue nil\n";
        let d = e.delta("a.rb", new, Some(old), Stage::Session);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].line, 3);
    }

    #[test]
    fn workspace_rieng_ngon_ngu_va_version() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join(".codeguard.yml"),
            "languages: [javascript]\nversions: {node: \"20\"}\nworkspaces:\n  - path: legacy\n    languages: [ruby]\n    versions: {ruby: \"2.1.5\", rails: \"3.2.22\"}\n  - path: api/\n    languages: [ruby]\n    versions: {ruby: \"3.3.3\", rails: \"7.1.3\"}\n",
        )
        .unwrap();
        let e = Engine::load(d.path()).unwrap();
        let ids = |rel: &str, text: &str| -> Vec<String> {
            e.scan_text(rel, text, Stage::Ci)
                .into_iter()
                .map(|f| f.rule_id)
                .collect()
        };
        // `&.` chỉ cấm ở Ruby 2.1; update_attributes chỉ cấm ở Rails >= 6.1.
        assert_eq!(
            ids("legacy/app/a.rb", "x = u&.name\n"),
            vec!["ruby.compat.safe-navigation"]
        );
        assert!(ids("api/app/a.rb", "x = u&.name\n").is_empty());
        assert_eq!(
            ids("api/app/a.rb", "u.update_attributes(a: 1)\n"),
            vec!["ruby.rails.update-attributes"]
        );
        assert!(ids("legacy/app/a.rb", "u.update_attributes(a: 1)\n").is_empty());
        // Gốc chỉ bật javascript: luật Ruby không chạy, luật chung vẫn chạy.
        assert!(ids("tools/x.rb", "binding.pry\n").is_empty());
        assert_eq!(
            ids("tools/x.rb", "<<<<<<< HEAD\n"),
            vec!["universal.vcs.conflict-marker"]
        );
        assert_eq!(ids("web/a.js", "debugger;\n"), vec!["js.debugger"]);
        // `legacy2` không thuộc workspace `legacy`.
        assert_eq!(e.workspace_of("legacy2/a.rb").label(), "(gốc)");
        assert_eq!(e.workspace_of("api").label(), "api");
    }

    #[test]
    fn workspace_sai_bao_loi() {
        for bad in [
            "workspaces: [{path: ../x}]",
            "workspaces: [{path: a}, {path: a/}]",
            "workspaces: [{path: a, languages: [cobol]}]",
        ] {
            let d = tempfile::tempdir().unwrap();
            std::fs::write(d.path().join(".codeguard.yml"), bad).unwrap();
            assert!(Engine::load(d.path()).is_err(), "{bad}");
        }
    }

    #[test]
    fn duong_dan_ngoai_repo() {
        let (d, e) = engine();
        assert_eq!(
            e.relative(&d.path().join("a/b.rb").to_string_lossy())
                .as_deref(),
            Some("a/b.rb")
        );
        assert_eq!(e.relative("/etc/passwd"), None);
        assert!(e.is_protected(".codeguard.yml"));
        assert!(e.is_protected(".codeguard/rules/x.yml"));
        assert!(e.is_ignored("vendor/bundle/x.rb"));
        assert!(e.is_ignored("web/node_modules/x/i.js"));
    }
}
