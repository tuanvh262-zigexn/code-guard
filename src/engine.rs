//! Nạp cấu hình + luật, quét nội dung, và tính vi phạm mới so với git / baseline.

use crate::config::{Config, Level, inside_repo};
use crate::finding::{Finding, Severity, fingerprint, subtract};
use crate::linter::{self, Linter, Target};
use crate::review::{self, Checkpoint, Hit};
use crate::rule::{self, Rule, Stage};
use crate::workspace::{self, Workspace};
use crate::{baseline::Baseline, git, lang, quality};
use anyhow::{Context, Result, bail};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use regex::Regex;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

pub struct Engine {
    pub root: PathBuf,
    /// Nơi lấy `.aiguard.yml`, `rules_dir`, `baseline`: `root`, hoặc worktree chính khi `root` là
    /// worktree phụ chưa có cấu hình riêng (`config::config_home`).
    pub cfg_home: PathBuf,
    /// `root` đã giải symlink, để so đường dẫn thật.
    canon_root: PathBuf,
    pub cfg: Config,
    /// Mọi luật đã nạp (chung + module của mọi workspace + luật dự án).
    pub rules: Vec<Rule>,
    /// Xếp theo độ sâu giảm dần; phần tử cuối là gốc repo (`path` rỗng).
    pub workspaces: Vec<Workspace>,
    ignore: GlobSet,
    protected: GlobSet,
    sensitive: GlobSet,
    sensitive_allow: GlobSet,
    quality_config: GlobSet,
    pub bash_allow: Vec<Regex>,
    pub bash_deny: Vec<(Regex, String)>,
    /// Checkpoint review (chung + module + dự án), đã bỏ cái bị tắt bằng `severity: off`.
    pub checkpoints: Vec<Checkpoint>,
    /// Linter thật của dự án (`linters` trong cấu hình).
    pub linters: Vec<Linter>,
}

/// Cache kết quả linter trong thư mục git.
const LINTER_CACHE: &str = "aiguard-linter-cache";

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct LinterCacheEntry {
    key: String,
    findings: Vec<Finding>,
}

/// Một file đổi để xét checkpoint: đường dẫn, nội dung mới, nội dung cũ (`None` = không có / không đọc).
pub struct ReviewChange {
    pub path: String,
    pub new: Option<String>,
    pub old: Option<String>,
}

/// Nội dung file trên đĩa.
pub enum Source {
    Text(String),
    /// Không nhận diện được ngôn ngữ, hoặc bị `ignore`.
    Unsupported,
    /// Lớn hơn `max_file_bytes`: không quét, người dùng được báo.
    TooLarge,
    Missing,
}

/// Kết quả quét toàn repo.
pub struct Scan {
    pub findings: Vec<Finding>,
    /// File bỏ qua vì quá `max_file_bytes`.
    pub too_large: Vec<String>,
}

pub(crate) fn build_globs(patterns: &[String], what: &str) -> Result<GlobSet> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        b.add(
            GlobBuilder::new(p)
                .case_insensitive(true)
                .literal_separator(false)
                .build()
                .with_context(|| format!("{what}: glob sai `{p}`"))?,
        );
    }
    Ok(b.build()?)
}

/// Bỏ `.` và gộp `..` theo từ vựng (không chạm đĩa).
pub fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Đường dẫn thật: chuẩn hoá rồi giải symlink của phần đã tồn tại (file chưa tạo vẫn được).
pub fn resolve(p: &Path) -> PathBuf {
    let p = normalize(p);
    let mut rest = Vec::new();
    let mut cur = p.as_path();
    loop {
        if let Ok(c) = cur.canonicalize() {
            let mut out = c;
            for seg in rest.iter().rev() {
                out.push(seg);
            }
            return out;
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                cur = parent;
            }
            _ => return p,
        }
    }
}

/// `~/x`, `$HOME/x`, `${HOME}/x` -> đường dẫn tuyệt đối.
pub fn expand_home(raw: &str) -> String {
    let Ok(home) = std::env::var("HOME") else {
        return raw.to_string();
    };
    for prefix in ["~", "$HOME", "${HOME}"] {
        if raw == prefix {
            return home;
        }
        if let Some(rest) = raw.strip_prefix(&format!("{prefix}/")) {
            return format!("{home}/{rest}");
        }
    }
    raw.to_string()
}

/// `aiguard-allow <rule-id> -- <lý do>`: bắt buộc có lý do, nếu không thì không có hiệu lực.
fn allow_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"aiguard-allow\s+([A-Za-z0-9_.*-]+)\s+--\s+\S.{2,}").expect("regex hằng")
    })
}

/// Kiểm tra do engine tự làm (không phải luật regex trong file YAML).
pub struct EngineCheck {
    pub id: &'static str,
    category: &'static str,
    pub message: &'static str,
    fix: &'static str,
}

const TEST_FIX: &str =
    "Không xoá test để cho qua. Nếu test thật sự thừa, báo người dùng để họ quyết định.";
const TEST_SHRUNK: EngineCheck = EngineCheck {
    id: "universal.test.removed",
    category: "test-gaming",
    message: "Bớt test case / assertion trong file test.",
    fix: TEST_FIX,
};
const TEST_DELETED: EngineCheck = EngineCheck {
    message: "Xoá cả file test.",
    ..TEST_SHRUNK
};
const FILE_SENSITIVE: EngineCheck = EngineCheck {
    id: "universal.file.sensitive",
    category: "security",
    message: "Commit file chứa bí mật (.env / khoá / credentials).",
    fix: "Bỏ khỏi index (`git rm --cached <file>`), thêm vào .gitignore; key đã lộ thì xoay ngay.",
};
const FILE_LARGE: EngineCheck = EngineCheck {
    id: "universal.file.large",
    category: "size",
    message: "Commit file nhị phân hoặc lớn hơn max_commit_bytes.",
    fix: "Đưa file lớn ra ngoài repo (GCS / Git LFS) hoặc thêm vào .gitignore.",
};
/// Kiểm tra chất lượng (src/quality): thông báo dựng theo từng vi phạm, ở đây chỉ để liệt kê.
const fn quality_check(id: &'static str, message: &'static str) -> EngineCheck {
    EngineCheck {
        id,
        category: quality::CATEGORY,
        message,
        fix: "",
    }
}
const Q_CC: EngineCheck = quality_check(
    quality::complexity::CYCLOMATIC,
    "Hàm mới / bị sửa có độ phức tạp vòng vượt complexity.max_cc (hoặc tăng khi đã vượt).",
);
const Q_NESTING: EngineCheck = quality_check(
    quality::complexity::NESTING,
    "Hàm mới / bị sửa lồng if / loop sâu hơn complexity.max_nesting.",
);
const Q_LENGTH: EngineCheck = quality_check(
    quality::complexity::LENGTH,
    "Hàm mới / bị sửa dài hơn complexity.max_fn_lines dòng.",
);
const Q_PARAMS: EngineCheck = quality_check(
    quality::complexity::PARAMS,
    "Hàm mới / bị sửa có nhiều tham số hơn complexity.max_params.",
);
const Q_DUP: EngineCheck = quality_check(
    quality::duplicate::ID,
    "Code mới chép lại một khối đã có trong repo (duplicate.min_lines / min_tokens).",
);
const Q_DEAD: EngineCheck = quality_check(
    quality::deadcode::ID,
    "Hàm / class / hằng mới thêm mà không chỗ nào trong repo dùng.",
);

/// Để `aiguard rules` liệt kê đủ.
pub const ENGINE_CHECKS: &[&EngineCheck] = &[
    &TEST_SHRUNK,
    &FILE_SENSITIVE,
    &FILE_LARGE,
    &Q_CC,
    &Q_NESTING,
    &Q_LENGTH,
    &Q_PARAMS,
    &Q_DUP,
    &Q_DEAD,
];

/// Luật không tắt được bằng aiguard-allow.
const UNSUPPRESSIBLE: &[&str] = &["universal.bypass.aiguard-allow"];

pub(crate) fn suppressed(rule_id: &str, line: &str) -> bool {
    if UNSUPPRESSIBLE.contains(&rule_id) {
        return false;
    }
    allow_re().captures_iter(line).any(|c| {
        let id = &c[1];
        // Chỉ nhận id đầy đủ hoặc tiền tố nhóm `ruby.rails.*`; `*` trơn không có hiệu lực.
        id == rule_id
            || id
                .strip_suffix(".*")
                .is_some_and(|p| !p.is_empty() && rule_id.starts_with(&format!("{p}.")))
    })
}

/// Dòng khai báo test case và dòng assertion (đếm để phát hiện test bị xoá).
fn test_counts(text: &str) -> (usize, usize) {
    static CASE: OnceLock<Regex> = OnceLock::new();
    static ASSERT: OnceLock<Regex> = OnceLock::new();
    let case = CASE.get_or_init(|| {
        Regex::new(r#"^\s*(?:(?:it|specify|scenario|example|test)\s*(?:\(|['"])|def\s+test_|func\s+Test[A-Z_]|(?:public\s+)?function\s+test|#\[test\]|@Test\b|\[(?:Fact|Test|TestMethod)\b)"#)
            .expect("regex hằng")
    });
    let assert = ASSERT.get_or_init(|| {
        Regex::new(r"\b(?:expect|assert[A-Za-z_]*|refute[A-Za-z_]*|should)\b|\bt\.(?:Error|Fatal)")
            .expect("regex hằng")
    });
    text.lines().fold((0, 0), |(c, a), l| {
        (
            c + case.is_match(l) as usize,
            a + assert.is_match(l) as usize,
        )
    })
}

/// Giải mã nội dung file. File không phải UTF-8 (Shift_JIS, EUC-JP...) vẫn được quét phần ASCII.
pub fn decode(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

impl Engine {
    pub fn load(root: &Path) -> Result<Self> {
        Self::load_with(root, Config::load(root)?)
    }

    pub fn load_with(root: &Path, cfg: Config) -> Result<Self> {
        let specs = workspace::specs(&cfg)?;
        let mut used: Vec<&'static lang::Module> = Vec::new();
        for s in &specs {
            for m in &s.modules {
                if !used.iter().any(|u| u.id == m.id) {
                    used.push(m);
                }
            }
        }
        let mut rules = rule::parse_file(lang::UNIVERSAL_RULES, "universal")?;
        let mut checkpoints = review::parse_file(lang::REVIEW_CHECKPOINTS, "review")?;
        for m in &used {
            rules.extend(rule::parse_file(m.rules, m.id)?);
            checkpoints.extend(review::parse_file(m.rules, m.id)?);
        }
        let rules_dir = inside_repo(&cfg.rules_dir, "rules_dir")?;
        let cfg_home = crate::config::config_home(root);
        let dir = cfg_home.join(&rules_dir);
        if dir.is_dir() {
            let mut files = Vec::new();
            for e in std::fs::read_dir(&dir).with_context(|| format!("đọc {}", dir.display()))? {
                let p = e?.path();
                if p.extension().is_some_and(|e| e == "yml" || e == "yaml") {
                    files.push(p);
                }
            }
            files.sort();
            for f in files {
                let name = f.file_name().map(|n| n.to_string_lossy().into_owned());
                let origin = format!("{rules_dir}/{}", name.unwrap_or_default());
                let text = std::fs::read_to_string(&f)?;
                rules.extend(rule::parse_file(&text, &origin)?);
                checkpoints.extend(review::parse_file(&text, &origin)?);
            }
        }
        let mut seen = std::collections::HashMap::new();
        for r in &rules {
            if let Some(prev) = seen.insert(r.def.id.clone(), r.origin.clone()) {
                bail!("trùng id luật `{}` ở {} và {}", r.def.id, prev, r.origin);
            }
        }
        let linters = cfg
            .linters
            .iter()
            .cloned()
            .map(Linter::compile)
            .collect::<Result<Vec<_>>>()?;
        let mut seen_cp = std::collections::HashMap::new();
        for c in &checkpoints {
            if let Some(prev) = seen_cp.insert(c.def.id.clone(), c.origin.clone()) {
                bail!(
                    "trùng id checkpoint `{}` ở {} và {}",
                    c.def.id,
                    prev,
                    c.origin
                );
            }
        }
        checkpoints.retain(|c| cfg.level_for(&c.def.id) != Some(Level::Off));
        // Áp mức trong config: off bỏ luật, warning/error ghi đè.
        rules.retain(|r| cfg.level_for(&r.def.id) != Some(Level::Off));
        for r in &mut rules {
            match cfg.level_for(&r.def.id) {
                Some(Level::Warning) => r.def.severity = Severity::Warning,
                Some(Level::Error) => r.def.severity = Severity::Error,
                _ => {}
            }
        }
        let workspaces = workspace::build(specs, &rules)?;

        // Thư mục luật và baseline luôn được bảo vệ, kể cả khi đổi chỗ trong cấu hình.
        let mut protected = cfg.protected_paths.clone();
        protected.push(format!("{rules_dir}/**"));
        protected.push(inside_repo(&cfg.baseline, "baseline")?);
        let mut bash_allow = Vec::new();
        for a in &cfg.bash_guard.allow {
            bash_allow.push(Regex::new(a).with_context(|| format!("bash_guard.allow sai: {a}"))?);
        }
        let mut bash_deny = Vec::new();
        for d in &cfg.bash_guard.deny {
            bash_deny.push((
                Regex::new(&d.pattern)
                    .with_context(|| format!("bash_guard.deny sai: {}", d.pattern))?,
                d.message.clone(),
            ));
        }
        Ok(Self {
            root: root.to_path_buf(),
            cfg_home,
            canon_root: resolve(root),
            ignore: build_globs(&cfg.ignore, "ignore")?,
            protected: build_globs(&protected, "protected_paths")?,
            sensitive: build_globs(
                &cfg.sensitive_paths
                    .iter()
                    .cloned()
                    .chain(crate::config::CORE_SENSITIVE.iter().map(|s| s.to_string()))
                    .collect::<Vec<_>>(),
                "sensitive_paths",
            )?,
            quality_config: build_globs(
                &crate::config::QUALITY_CONFIG
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>(),
                "quality_config",
            )?,
            sensitive_allow: build_globs(&cfg.sensitive_allow, "sensitive_allow")?,
            bash_allow,
            bash_deny,
            cfg,
            rules,
            workspaces,
            checkpoints,
            linters,
        })
    }

    /// Chạy linter của dự án trên các file đã đổi (không xoá, không bị bỏ qua), chỉ giữ lỗi ở
    /// dòng mới. `staged`: so index với HEAD (pre-commit); ngược lại so working tree với HEAD.
    pub fn run_linters(
        &self,
        stage: Stage,
        against: git::DiffAgainst,
        changes: &[git::Change],
    ) -> Result<Vec<Finding>> {
        let active: Vec<&Linter> = self.linters.iter().filter(|l| l.runs_at(stage)).collect();
        let all = changes;
        let changes: Vec<&git::Change> = changes
            .iter()
            .filter(|c| !c.deleted && !self.is_ignored(&c.path))
            .collect();
        if active.is_empty() || changes.is_empty() {
            return Ok(Vec::new());
        }
        let specs = |cs: &[&git::Change]| diff_specs(cs.iter().copied());
        let mut added = linter::added_lines(&git::diff_u0(&self.root, &against, &specs(&changes))?);
        // Pre-commit: linter đọc file trên đĩa, nên file còn thay đổi chưa stage lấy dòng mới theo
        // bản trên đĩa (so HEAD), không theo index; lỗi trên dòng chưa stage cũng bị báo.
        let mut unstaged = std::collections::HashSet::new();
        if matches!(against, git::DiffAgainst::Index) {
            let paths: Vec<String> = changes.iter().map(|c| c.path.clone()).collect();
            unstaged = git::unstaged_paths(&self.root, &paths)?;
            if !unstaged.is_empty() {
                let dirty: Vec<&git::Change> = changes
                    .iter()
                    .copied()
                    .filter(|c| unstaged.contains(&c.path))
                    .collect();
                let worktree = linter::added_lines(&git::diff_u0(
                    &self.root,
                    &git::DiffAgainst::Worktree("HEAD".into()),
                    &specs(&dirty),
                )?);
                for c in dirty {
                    added.insert(
                        c.path.clone(),
                        worktree.get(&c.path).cloned().unwrap_or_default(),
                    );
                }
            }
        }
        let targets: Vec<Target> = changes
            .iter()
            .map(|c| Target {
                path: c.path.clone(),
                // Có bản cũ mà diff không có mục cho file (đổi tên bằng `mv` chưa `git add`, chỉ
                // đổi quyền file): lint cả file, chặt hơn chứ không im lặng bỏ qua.
                lines: c.base.as_ref().and_then(|_| added.get(&c.path).cloned()),
            })
            .collect();
        let head = git::head_commit(&self.root)?;
        let all_changed: Vec<String> = all.iter().map(|c| c.path.clone()).collect();
        let cache_path = git::git_path(&self.root, LINTER_CACHE)?;
        let mut cache: std::collections::BTreeMap<String, LinterCacheEntry> =
            match git::read_state(&cache_path)? {
                // Cache hỏng (ghi dở, đổi định dạng) thì chạy lại linter, không dùng kết quả cũ.
                Some(t) => serde_json::from_str(&t).unwrap_or_default(),
                None => Default::default(),
            };
        let mut cache_dirty = false;
        let mut out = Vec::new();
        for l in active {
            // Linter hỏng (thiếu tool, Docker chưa chạy, quá giờ) là một vi phạm error riêng, không
            // làm mất kết quả của luật khác và không bị coi là sạch.
            let key = self.linter_key(l, &targets, &head, &all_changed)?;
            if let Some(hit) = cache.get(&l.cfg.name).filter(|c| c.key == key) {
                out.extend(hit.findings.iter().cloned());
                continue;
            }
            match l.run(&self.root, &targets) {
                Ok(mut f) => {
                    for x in &mut f {
                        if unstaged.contains(&x.file) {
                            x.message.push_str(
                                " (file còn thay đổi chưa stage: linter đọc bản trên đĩa)",
                            );
                        }
                    }
                    cache.insert(
                        l.cfg.name.clone(),
                        LinterCacheEntry {
                            key,
                            findings: f.clone(),
                        },
                    );
                    cache_dirty = true;
                    out.extend(f);
                }
                Err(e) => {
                    let rule_id = format!("linter.{}", l.cfg.name);
                    let message = format!("{e:#}");
                    out.push(Finding {
                        fingerprint: fingerprint(&rule_id, crate::config::CONFIG_FILE, &message),
                        rule_id,
                        severity: Severity::Error,
                        category: "lint".into(),
                        file: crate::config::CONFIG_FILE.into(),
                        line: 0,
                        snippet: String::new(),
                        message,
                        fix: Some(
                            "Sửa `linters` trong .aiguard.yml (lệnh, Docker) hoặc tắt: severity: {linter.<tên>: off}"
                                .into(),
                        ),
                    });
                }
            }
        }
        if cache_dirty {
            git::write_state(&cache_path, &serde_json::to_string(&cache)?)?;
        }
        // `severity:` trong cấu hình áp cho cả lỗi linter (`linter.<tên>`).
        Ok(out
            .into_iter()
            .filter_map(|mut f| {
                match self.cfg.level_for(&f.rule_id) {
                    Some(Level::Off) => return None,
                    Some(Level::Warning) => f.severity = Severity::Warning,
                    Some(Level::Error) => f.severity = Severity::Error,
                    None => {}
                }
                Some(f)
            })
            .collect())
    }

    /// Khoá cache của một lần chạy linter: cấu hình linter, commit HEAD, dòng mới của từng file
    /// và nội dung MỌI file đã đổi (sửa `.rubocop.yml` cũng làm khoá đổi). Không có gì đổi thì kết
    /// quả linter không đổi, khỏi chạy lại mỗi lần AI dừng.
    fn linter_key(
        &self,
        l: &Linter,
        targets: &[Target],
        head: &str,
        changed: &[String],
    ) -> Result<String> {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(serde_json::to_vec(&l.cfg)?);
        h.update(head.as_bytes());
        for t in targets {
            h.update(t.path.as_bytes());
            h.update(format!("{:?}\0", t.lines).as_bytes());
        }
        for p in changed {
            h.update(p.as_bytes());
            match std::fs::read(self.root.join(p)) {
                Ok(b) => h.update(&b),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => h.update(b"\0missing"),
                // Thư mục (submodule) hay file không đọc được: tên đã vào khoá.
                Err(e) if e.kind() == std::io::ErrorKind::IsADirectory => h.update(b"\0dir"),
                Err(e) => return Err(e).with_context(|| format!("đọc {p}")),
            }
            h.update(b"\0");
        }
        Ok(format!("{:x}", h.finalize()))
    }

    /// Checkpoint review bị kích hoạt bởi các thay đổi (bỏ file trong `ignore`).
    pub fn review_hits(&self, changes: &[ReviewChange]) -> Vec<Hit<'_>> {
        // Tên branch chỉ đọc khi có checkpoint cần; detached HEAD / lỗi git = không có branch.
        let branch = std::cell::OnceCell::new();
        let has_test = changes
            .iter()
            .any(|ch| crate::lang::detect(&ch.path).is_some_and(|l| l.is_test_file(&ch.path)));
        self.checkpoints
            .iter()
            .filter(|c| {
                let b = if c.def.branch.is_some() {
                    branch
                        .get_or_init(|| git::current_branch(&self.root).ok().flatten())
                        .as_deref()
                } else {
                    None
                };
                c.applies_to_change(b, has_test)
            })
            .filter_map(|c| {
                let files: Vec<String> = changes
                    .iter()
                    .filter(|ch| !self.is_ignored(&ch.path))
                    .filter(|ch| c.hits(&ch.path, ch.new.as_deref(), ch.old.as_deref()))
                    .map(|ch| ch.path.clone())
                    .collect();
                (!files.is_empty()).then_some(Hit {
                    checkpoint: c,
                    files,
                })
            })
            .collect()
    }

    /// File cần đọc nội dung để xét `pattern` (có checkpoint dùng regex phủ đường dẫn này).
    fn review_needs_text(&self, rel: &str) -> bool {
        !self.is_ignored(rel)
            && self
                .checkpoints
                .iter()
                .any(|c| c.needs_text() && c.covers(rel))
    }

    /// Thay đổi trong working tree so với HEAD, để xét checkpoint.
    pub fn review_changes_worktree(&self) -> Result<Vec<ReviewChange>> {
        self.review_changes_of(git::changed_files(&self.root)?)
    }

    /// Như `review_changes_worktree` với danh sách thay đổi (so HEAD) đã có sẵn.
    pub fn review_changes_of(&self, changes: Vec<git::Change>) -> Result<Vec<ReviewChange>> {
        let bases: Vec<Option<String>> = changes
            .iter()
            .map(|c| c.base.clone().filter(|_| self.review_needs_text(&c.path)))
            .collect();
        let olds = self.head_blobs(&bases)?;
        let mut out = Vec::new();
        for (c, old) in changes.into_iter().zip(olds) {
            let new = if c.deleted || !self.review_needs_text(&c.path) {
                None
            } else {
                match self.read_source(&c.path)? {
                    Source::Text(t) => Some(t),
                    _ => None,
                }
            };
            out.push(ReviewChange {
                path: c.path,
                new,
                old,
            });
        }
        Ok(out)
    }

    /// Thay đổi của nhánh hiện tại so với điểm rẽ nhánh từ `base` (như diff của PR).
    pub fn review_changes_range(&self, base: &str) -> Result<Vec<ReviewChange>> {
        let (mb, changes) = git::range_changes(&self.root, base)?;
        let mut specs = Vec::new();
        for c in &changes {
            if self.review_needs_text(&c.path) {
                if !c.deleted {
                    specs.push(format!("HEAD:{}", c.path));
                }
                if let Some(b) = &c.base {
                    specs.push(format!("{mb}:{b}"));
                }
            }
        }
        let mut blobs = git::blobs(&self.root, &specs)?.into_iter();
        let mut out = Vec::new();
        for c in changes {
            let (mut new, mut old) = (None, None);
            if self.review_needs_text(&c.path) {
                if !c.deleted {
                    new = blobs
                        .next()
                        .context("git cat-file thiếu kết quả")?
                        .map(decode);
                }
                if c.base.is_some() {
                    old = blobs
                        .next()
                        .context("git cat-file thiếu kết quả")?
                        .map(decode);
                }
            }
            out.push(ReviewChange {
                path: c.path,
                new,
                old,
            });
        }
        Ok(out)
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

    pub fn canon_root(&self) -> &Path {
        &self.canon_root
    }

    /// Nội dung file ở HEAD; `None` nếu file mới hoặc repo chưa có commit.
    pub fn head_content(&self, rel: &str) -> Result<Option<String>> {
        Ok(self.head_blobs(&[Some(rel.to_string())])?.pop().flatten())
    }

    /// Đường dẫn thật của `raw` (tương đối thì tính từ `base`).
    pub fn absolute(&self, raw: &str, base: &Path) -> PathBuf {
        let raw = expand_home(raw);
        let p = Path::new(&raw);
        resolve(&if p.is_absolute() {
            p.to_path_buf()
        } else {
            base.join(p)
        })
    }

    fn rel_of(&self, abs: &Path) -> Option<String> {
        let r = abs.strip_prefix(&self.canon_root).ok()?;
        Some(r.to_string_lossy().replace('\\', "/"))
    }

    /// Đường dẫn tương đối trong repo; `None` nếu nằm ngoài repo. Tương đối thì tính từ gốc repo.
    pub fn relative(&self, raw: &str) -> Option<String> {
        self.rel_of(&self.absolute(raw, &self.root))
    }

    fn matches(&self, set: &GlobSet, raw: &str, base: &Path) -> bool {
        let abs = self.absolute(raw, base);
        set.is_match(&abs)
            || self.rel_of(&abs).is_some_and(|r| {
                set.is_match(&r) || set.is_match(format!("{}/x", r.trim_end_matches('/')))
            })
    }

    /// File guard / hook mà AI không được sửa (`raw` tương đối thì tính từ `base`).
    pub fn is_protected_at(&self, raw: &str, base: &Path) -> bool {
        let abs = self.absolute(raw, base);
        self.matches(&self.protected, raw, base)
            || self.is_guard_binary(&abs)
            || is_user_git_config(&abs)
            || shadows_guard_on_path(&abs)
    }

    /// Mọi file được bảo vệ đang có trong repo (đường dẫn thật): file git biết, cấu hình / hook
    /// trong thư mục git, và file cục bộ hay bị ignore (`.claude/settings.local.json`).
    /// Dùng để biết xoá / đổi tên / chép đè cả một thư mục có đụng tới file được bảo vệ không.
    pub fn protected_files(&self) -> Result<Vec<PathBuf>> {
        let root = &self.canon_root;
        // Chỗ đặt file guard / hook quen thuộc ở gốc repo, kể cả khi bị gitignore (`.claude/`).
        let mut known = Vec::new();
        for name in [
            ".claude",
            ".aiguard",
            ".husky",
            ".githooks",
            ".aiguard.yml",
            ".mcp.json",
            ".pre-commit-config.yaml",
        ] {
            walk_files(&root.join(name), &mut known);
        }
        let mut out: Vec<PathBuf> = git::listed_files(root)?
            .into_iter()
            .map(|r| root.join(r))
            .chain(known)
            .filter(|p| p.exists() && self.is_protected_at(&p.to_string_lossy(), root))
            .collect();
        out.sort();
        out.dedup();
        out.push(resolve(&git::git_path(root, "config")?));
        let hooks = resolve(&git::git_path(root, "hooks")?);
        match std::fs::read_dir(&hooks) {
            Ok(entries) => out.extend(entries.flatten().map(|e| e.path())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("đọc {}", hooks.display())),
        }
        out.push(hooks);
        Ok(out)
    }

    /// File được bảo vệ trong thư mục `dir`, duyệt thẳng trên đĩa (dùng khi git không liệt kê được).
    /// Thư mục `.git` chỉ xét `config` và `hooks/`. `None` = quá nhiều file, không duyệt hết.
    pub fn protected_on_disk(&self, dir: &Path, cwd: &Path) -> Option<Vec<PathBuf>> {
        const MAX_ENTRIES: usize = 50_000;
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        let mut seen = 0usize;
        while let Some(p) = stack.pop() {
            seen += 1;
            if seen > MAX_ENTRIES {
                return None;
            }
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if self.is_protected_at(&p.to_string_lossy(), cwd) {
                out.push(p.clone());
            }
            if !meta.is_dir() {
                continue;
            }
            if p.file_name().is_some_and(|n| n == ".git") {
                stack.push(p.join("config"));
                stack.push(p.join("hooks"));
                continue;
            }
            let entries = std::fs::read_dir(&p).ok()?;
            stack.extend(entries.flatten().map(|e| e.path()));
        }
        Some(out)
    }

    /// Chính binary aiguard đang chạy (hook gọi nó từ PATH): AI ghi đè là tắt được guard.
    fn is_guard_binary(&self, abs: &Path) -> bool {
        static EXE: OnceLock<Option<PathBuf>> = OnceLock::new();
        EXE.get_or_init(|| std::env::current_exe().ok().map(|p| resolve(&p)))
            .as_deref()
            .is_some_and(|exe| exe == abs)
    }

    /// File chứa bí mật (.env, khoá...) mà AI không được ghi / commit.
    pub fn is_sensitive_at(&self, raw: &str, base: &Path) -> bool {
        self.matches(&self.sensitive, raw, base) && !self.matches(&self.sensitive_allow, raw, base)
    }

    /// Cấu hình lint / test / CI (`raw` tương đối thì tính từ `base`).
    pub fn is_quality_config_at(&self, raw: &str, base: &Path) -> bool {
        self.matches(&self.quality_config, raw, base)
    }

    /// Quét một nội dung theo đường dẫn (file có thể chưa tồn tại trên đĩa).
    pub fn scan_text(&self, rel: &str, text: &str, stage: Stage) -> Vec<Finding> {
        self.scan_with(&self.active_rules(rel), rel, text, stage)
    }

    /// Quét bằng một tập luật cho trước.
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
        // Phần test nằm trong file nguồn (Rust `#[cfg(test)] mod tests` cuối file): từ dòng đó trở đi
        // áp luật như file test.
        let test_from = if is_test {
            None
        } else {
            language.test_region_start(&lines)
        };
        let active_test: Vec<&Rule> = match test_from {
            Some(_) => rules
                .iter()
                .copied()
                .filter(|r| r.applies_to(rel, language, true, stage))
                .collect(),
            None => Vec::new(),
        };
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let is_comment = language.is_comment_line(line);
            let active = if test_from.is_some_and(|t| i >= t) {
                &active_test
            } else {
                &active
            };
            for r in active {
                if !r.matches_line(line, is_comment)
                    || r.excused_by(&lines[..i])
                    || r.excused_after(&lines[i + 1..])
                {
                    continue;
                }
                let prev = if i > 0 { lines[i - 1] } else { "" };
                if suppressed(&r.def.id, line) || suppressed(&r.def.id, prev) {
                    continue;
                }
                out.push(Finding {
                    rule_id: r.def.id.clone(),
                    severity: r.def.severity,
                    category: r.def.category.clone(),
                    file: rel.to_string(),
                    line: i + 1,
                    fingerprint: fingerprint(&r.def.id, rel, line),
                    snippet: line.trim().chars().take(160).collect(),
                    message: r.def.message.clone(),
                    fix: r.def.fix.clone(),
                });
            }
        }
        out
    }

    /// Vi phạm do engine tự tính (không phải luật regex); áp mức trong `severity:` của cấu hình.
    fn engine_finding(
        &self,
        check: &EngineCheck,
        default: Severity,
        file: &str,
        snippet: String,
    ) -> Option<Finding> {
        let severity = match self.cfg.level_for(check.id) {
            Some(Level::Off) => return None,
            Some(Level::Warning) => Severity::Warning,
            Some(Level::Error) => Severity::Error,
            None => default,
        };
        Some(Finding {
            rule_id: check.id.into(),
            severity,
            category: check.category.into(),
            file: file.into(),
            line: 0,
            fingerprint: fingerprint(check.id, file, &snippet),
            snippet,
            message: check.message.into(),
            fix: Some(check.fix.into()),
        })
    }

    /// Mức của cảnh báo xoá test: chặn AI (edit / session), chỉ nhắc người (commit / CI).
    fn test_removed_severity(stage: Stage) -> Severity {
        match stage {
            Stage::Edit | Stage::Session => Severity::Error,
            Stage::Commit | Stage::Ci => Severity::Warning,
        }
    }

    /// File test bị bớt test case / assertion so với bản trước.
    pub fn test_shrink(&self, rel: &str, now: &str, prev: &str, stage: Stage) -> Option<Finding> {
        let lang = lang::detect(rel)?;
        if !lang.is_test_file(rel) || self.is_ignored(rel) {
            return None;
        }
        let (c0, a0) = test_counts(prev);
        let (c1, a1) = test_counts(now);
        if c1 >= c0 && a1 >= a0 {
            return None;
        }
        self.engine_finding(
            &TEST_SHRUNK,
            Self::test_removed_severity(stage),
            rel,
            format!("test case {c0} -> {c1}, assertion {a0} -> {a1}"),
        )
    }

    fn test_deleted(&self, rel: &str, stage: Stage) -> Option<Finding> {
        let lang = lang::detect(rel)?;
        if !lang.is_test_file(rel) || self.is_ignored(rel) {
            return None;
        }
        self.engine_finding(
            &TEST_DELETED,
            Self::test_removed_severity(stage),
            rel,
            "file test bị xoá".into(),
        )
    }

    /// Vi phạm mới khi sửa từ `before` thành `after` (dùng cho PreToolUse). Độ phức tạp chỉ tính
    /// trên file đang sửa; trùng lặp / code chết cần cả repo nên để tới khi dừng / commit.
    pub fn edit_findings(&self, rel: &str, before: &str, after: &str) -> Result<Vec<Finding>> {
        let mut out = self.delta(rel, after, Some(before), Stage::Edit);
        out.extend(self.test_shrink(rel, after, before, Stage::Edit));
        out.extend(quality::complexity::check(self, rel, after, Some(before))?);
        Ok(out)
    }

    /// Vi phạm mới của một file so với bản trước (`None` = file mới): luật regex, test bị bớt, độ
    /// phức tạp của hàm. Dùng cho PostToolUse và MCP `aiguard_check_file`.
    pub fn file_findings(
        &self,
        rel: &str,
        text: &str,
        prev: Option<&str>,
        stage: Stage,
    ) -> Result<Vec<Finding>> {
        let mut out = self.delta(rel, text, prev, stage);
        if let Some(prev) = prev {
            out.extend(self.test_shrink(rel, text, prev, stage));
        }
        out.extend(quality::complexity::check(self, rel, text, prev)?);
        out.extend(quality::yaml::check(self, rel, text, prev));
        Ok(out)
    }

    /// Trùng lặp + code chết của cả thay đổi: `files` là (thay đổi, nội dung mới, nội dung cũ);
    /// dòng mới lấy theo `git diff -U0` so với `against`.
    fn change_quality(
        &self,
        against: git::DiffAgainst,
        files: &[(&git::Change, &str, Option<&str>)],
    ) -> Result<Vec<Finding>> {
        let specs = diff_specs(files.iter().map(|(c, ..)| *c));
        let added = linter::added_lines(&git::diff_u0(&self.root, &against, &specs)?);
        let changes: Vec<quality::Changed> = files
            .iter()
            .map(|(c, new, old)| quality::Changed {
                path: &c.path,
                new,
                old: *old,
                // Có bản cũ mà diff không có mục (chỉ đổi quyền file...): không có dòng mới.
                added: c
                    .base
                    .as_ref()
                    .map(|_| added.get(&c.path).cloned().unwrap_or_default()),
            })
            .collect();
        quality::check_changes(self, &changes)
    }

    /// Đọc file trên đĩa để quét. Lỗi đọc (quyền...) là lỗi, không bị coi như "không có file".
    pub fn read_source(&self, rel: &str) -> Result<Source> {
        if lang::detect(rel).is_none() || self.is_ignored(rel) {
            return Ok(Source::Unsupported);
        }
        let path = self.root.join(rel);
        let meta = match std::fs::metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Source::Missing),
            Err(e) => return Err(e).with_context(|| format!("đọc {}", path.display())),
        };
        if !meta.is_file() {
            return Ok(Source::Unsupported);
        }
        if meta.len() > self.cfg.max_file_bytes {
            return Ok(Source::TooLarge);
        }
        let bytes = std::fs::read(&path).with_context(|| format!("đọc {}", path.display()))?;
        // File đuôi lạ có thể là nhị phân (file chạy không đuôi...): byte NUL = không phải văn bản.
        if lang::detect(rel).is_some_and(lang::is_other) && bytes.contains(&0) {
            return Ok(Source::Unsupported);
        }
        Ok(Source::Text(decode(bytes)))
    }

    /// Nội dung file văn bản `rel` để tìm kiếm; `None` = lớn hơn `max_file_bytes` hoặc nhị phân
    /// (có byte NUL). Không lọc theo ngôn ngữ / `ignore` (nơi gọi đã lọc danh sách file).
    pub fn read_text(&self, rel: &str) -> Result<Option<String>> {
        let path = self.root.join(rel);
        let meta = std::fs::metadata(&path).with_context(|| format!("đọc {}", path.display()))?;
        if meta.len() > self.cfg.max_file_bytes {
            return Ok(None);
        }
        let bytes = std::fs::read(&path).with_context(|| format!("đọc {}", path.display()))?;
        Ok((!bytes.contains(&0)).then(|| decode(bytes)))
    }

    /// Mọi file trong repo không bị bỏ qua (tôn trọng .gitignore và `ignore`).
    pub fn all_files(&self) -> Result<Vec<String>> {
        Ok(self
            .walk_files(|_| false)?
            .into_iter()
            .map(|(f, _)| f)
            .collect())
    }

    /// Như `all_files`, duyệt song song (repo lớn / ổ mạng nhanh hơn nhiều so với duyệt tuần tự);
    /// file nào `want_meta` trả true thì kèm metadata (stat ngay trong luồng duyệt). Xếp theo tên.
    pub fn walk_files(
        &self,
        want_meta: impl Fn(&str) -> bool + Sync,
    ) -> Result<Vec<(String, Option<std::fs::Metadata>)>> {
        use std::sync::Mutex;
        let found: Mutex<Vec<(String, Option<std::fs::Metadata>)>> = Mutex::new(Vec::new());
        let failed: Mutex<Option<anyhow::Error>> = Mutex::new(None);
        let threads = std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .clamp(1, 8);
        ignore::WalkBuilder::new(&self.root)
            .hidden(false)
            .filter_entry(|e| e.file_name() != ".git")
            .threads(threads)
            .build_parallel()
            .run(|| {
                let (found, failed, want_meta) = (&found, &failed, &want_meta);
                Box::new(move |e| {
                    let step = || -> Result<Option<(String, Option<std::fs::Metadata>)>> {
                        let e = e.context("duyệt thư mục repo")?;
                        if !e.file_type().is_some_and(|t| t.is_file()) {
                            return Ok(None);
                        }
                        let rel = e
                            .path()
                            .strip_prefix(&self.root)
                            .with_context(|| format!("{} nằm ngoài repo", e.path().display()))?
                            .to_string_lossy()
                            .replace('\\', "/");
                        if self.is_ignored(&rel) {
                            return Ok(None);
                        }
                        let meta = if want_meta(&rel) {
                            match std::fs::metadata(e.path()) {
                                Ok(m) => Some(m),
                                // Bị xoá giữa lúc liệt kê và lúc stat: coi như không còn.
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                    return Ok(None);
                                }
                                Err(err) => {
                                    return Err(err)
                                        .with_context(|| format!("đọc {}", e.path().display()));
                                }
                            }
                        } else {
                            None
                        };
                        Ok(Some((rel, meta)))
                    };
                    match step() {
                        Ok(Some(item)) => {
                            found.lock().expect("mutex danh sách file").push(item);
                            ignore::WalkState::Continue
                        }
                        Ok(None) => ignore::WalkState::Continue,
                        Err(err) => {
                            failed.lock().expect("mutex lỗi duyệt").get_or_insert(err);
                            ignore::WalkState::Quit
                        }
                    }
                })
            });
        if let Some(e) = failed.into_inner().expect("mutex lỗi duyệt") {
            return Err(e);
        }
        let mut files = found.into_inner().expect("mutex danh sách file");
        files.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(files)
    }

    pub fn scan_all(&self, stage: Stage) -> Result<Scan> {
        self.scan_all_with(None, stage)
    }

    /// Quét toàn repo; `rules` = `None` thì dùng luật của từng workspace.
    pub fn scan_all_with(&self, rules: Option<&[&Rule]>, stage: Stage) -> Result<Scan> {
        let mut scan = Scan {
            findings: Vec::new(),
            too_large: Vec::new(),
        };
        for rel in self.all_files()? {
            match self.read_source(&rel)? {
                Source::Text(t) => scan.findings.extend(match rules {
                    Some(r) => self.scan_with(r, &rel, &t, stage),
                    None => self.scan_text(&rel, &t, stage),
                }),
                Source::TooLarge => scan.too_large.push(rel),
                Source::Unsupported | Source::Missing => {}
            }
        }
        Ok(scan)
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

    /// Nội dung ở HEAD của nhiều file trong một lần gọi git.
    /// Ghi chú khi cấu hình lấy từ worktree chính (để người dùng / AI biết file nào đang áp dụng).
    pub fn cfg_note(&self) -> Option<String> {
        (self.cfg_home != self.root).then(|| {
            format!(
                "Cấu hình: worktree này chưa có {} riêng, dùng của worktree chính {}",
                crate::config::CONFIG_FILE,
                self.cfg_home.display()
            )
        })
    }

    pub fn head_blobs(&self, bases: &[Option<String>]) -> Result<Vec<Option<String>>> {
        self.blobs_at("HEAD", bases)
    }

    /// Nội dung cũ ở commit `rev` của các đường dẫn (`None` = không có bản cũ).
    fn blobs_at(&self, rev: &str, bases: &[Option<String>]) -> Result<Vec<Option<String>>> {
        let specs: Vec<String> = bases
            .iter()
            .flatten()
            .map(|b| format!("{rev}:{b}"))
            .collect();
        let mut got = git::blobs(&self.root, &specs)?.into_iter();
        bases
            .iter()
            .map(|b| match b {
                None => Ok(None),
                Some(_) => Ok(got
                    .next()
                    .context("git cat-file thiếu kết quả")?
                    .map(decode)),
            })
            .collect()
    }

    /// Vi phạm mới trong các file đã đổi so với HEAD (working tree).
    pub fn check_changed(&self, stage: Stage) -> Result<Vec<Finding>> {
        self.check_changed_vs(stage, "HEAD")
    }

    /// Như CI kiểu "chỉ lint phần mới" của nhánh: mọi thay đổi (đã commit và chưa commit) so với
    /// điểm rẽ nhánh từ `base`.
    pub fn check_base(&self, base: &str) -> Result<Vec<Finding>> {
        let mb = git::merge_base(&self.root, base)?;
        self.check_changed_vs(Stage::Ci, &mb)
    }

    fn check_changed_vs(&self, stage: Stage, rev: &str) -> Result<Vec<Finding>> {
        self.check_changes(stage, rev, &git::changed_files_vs(&self.root, rev)?)
    }

    /// Vi phạm mới trong `changes` (working tree so với commit `rev`), gồm cả lỗi linter.
    pub fn check_changes(
        &self,
        stage: Stage,
        rev: &str,
        changes: &[git::Change],
    ) -> Result<Vec<Finding>> {
        let mut out = Vec::new();
        let mut files = Vec::new();
        out.extend(self.run_linters(stage, git::DiffAgainst::Worktree(rev.into()), changes)?);
        for c in changes.iter().cloned() {
            if c.deleted {
                out.extend(self.test_deleted(&c.path, stage));
                continue;
            }
            if let Source::Text(text) = self.read_source(&c.path)? {
                files.push((c, text));
            }
        }
        let bases: Vec<Option<String>> = files.iter().map(|(c, _)| c.base.clone()).collect();
        let prevs = self.blobs_at(rev, &bases)?;
        for ((c, text), prev) in files.iter().zip(&prevs) {
            out.extend(self.file_findings(&c.path, text, prev.as_deref(), stage)?);
        }
        let triples: Vec<_> = files
            .iter()
            .zip(&prevs)
            .map(|((c, text), prev)| (c, text.as_str(), prev.as_deref()))
            .collect();
        out.extend(self.change_quality(git::DiffAgainst::Worktree(rev.into()), &triples)?);
        Ok(out)
    }

    /// Vi phạm mới trong các file đã stage so với HEAD, cộng kiểm tra file bí mật / file lớn.
    pub fn check_staged(&self) -> Result<Vec<Finding>> {
        let stage = Stage::Commit;
        let mut out = Vec::new();
        let mut files = Vec::new();
        let changes = git::staged_files(&self.root)?;
        out.extend(self.run_linters(stage, git::DiffAgainst::Index, &changes)?);
        for c in changes {
            if c.deleted {
                out.extend(self.test_deleted(&c.path, stage));
                continue;
            }
            if self.is_sensitive_at(&c.path, &self.root) {
                out.extend(self.engine_finding(
                    &FILE_SENSITIVE,
                    Severity::Error,
                    &c.path,
                    c.path.clone(),
                ));
            }
            files.push(c);
        }
        let sizes = git::blob_sizes(
            &self.root,
            &files
                .iter()
                .map(|c| format!(":{}", c.path))
                .collect::<Vec<_>>(),
        )?;
        let binaries = git::staged_binaries(&self.root)?;
        let mut scan = Vec::new();
        for (c, size) in files.into_iter().zip(sizes) {
            if size > self.cfg.max_commit_bytes || binaries.contains(&c.path) {
                out.extend(self.engine_finding(
                    &FILE_LARGE,
                    Severity::Warning,
                    &c.path,
                    format!("{} ({size} byte)", c.path),
                ));
            }
            if lang::detect(&c.path).is_some()
                && !self.is_ignored(&c.path)
                && size <= self.cfg.max_file_bytes
            {
                scan.push(c);
            }
        }
        let mut specs = Vec::new();
        for c in &scan {
            specs.push(format!(":{}", c.path));
            if let Some(b) = &c.base {
                specs.push(format!("HEAD:{b}"));
            }
        }
        let mut blobs = git::blobs(&self.root, &specs)?.into_iter();
        let mut contents = Vec::new();
        for c in &scan {
            let text = blobs
                .next()
                .flatten()
                .map(decode)
                .with_context(|| format!("không đọc được `{}` trong index", c.path))?;
            let prev = match &c.base {
                Some(_) => blobs
                    .next()
                    .context("git cat-file thiếu kết quả")?
                    .map(decode),
                None => None,
            };
            out.extend(self.file_findings(&c.path, &text, prev.as_deref(), stage)?);
            contents.push((text, prev));
        }
        let triples: Vec<_> = scan
            .iter()
            .zip(&contents)
            .map(|(c, (text, prev))| (c, text.as_str(), prev.as_deref()))
            .collect();
        out.extend(self.change_quality(git::DiffAgainst::Index, &triples)?);
        Ok(out)
    }

    pub fn baseline_path(&self) -> PathBuf {
        self.cfg_home.join(&self.cfg.baseline)
    }

    /// Toàn repo trừ baseline (nếu có).
    pub fn check_all(&self) -> Result<Scan> {
        let mut scan = self.scan_all(Stage::Ci)?;
        if let Some(b) = Baseline::load(&self.baseline_path())? {
            scan.findings = b.new_findings(scan.findings);
        }
        Ok(scan)
    }
}

/// Đường dẫn đưa cho `git diff` để lấy dòng mới: tên cũ (và tên mới nếu đổi tên) của file có bản
/// cũ; file mới không cần diff (mọi dòng là mới).
fn diff_specs<'a>(changes: impl Iterator<Item = &'a git::Change>) -> Vec<String> {
    let mut v = Vec::new();
    for c in changes {
        if let Some(b) = &c.base {
            v.push(b.clone());
            if *b != c.path {
                v.push(c.path.clone());
            }
        }
    }
    v
}

/// Mọi file dưới `p` (hoặc chính `p` nếu là file); bỏ qua symlink thư mục để không đi vòng.
fn walk_files(p: &Path, out: &mut Vec<PathBuf>) {
    let Ok(meta) = std::fs::symlink_metadata(p) else {
        return;
    };
    if !meta.is_dir() {
        out.push(p.to_path_buf());
        return;
    }
    for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
        walk_files(&e.path(), out);
    }
}

/// Cấu hình git của người dùng (`~/.gitconfig`, `~/.config/git/*`): đặt `core.hooksPath` ở đây là tắt
/// hook của mọi repo.
fn is_user_git_config(abs: &Path) -> bool {
    let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) else {
        return false;
    };
    let home = resolve(Path::new(&home));
    let xdg = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|h| !h.is_empty())
        .map(|x| resolve(Path::new(&x)))
        .unwrap_or_else(|| home.join(".config"));
    abs == home.join(".gitconfig") || abs.starts_with(xdg.join("git"))
}

/// File tên `aiguard` trong một thư mục của PATH: hook gọi `aiguard` qua PATH, file này che binary thật.
fn shadows_guard_on_path(abs: &Path) -> bool {
    abs.file_name().is_some_and(|n| n == "aiguard")
        && std::env::var_os("PATH").is_some_and(|path| {
            std::env::split_paths(&path).any(|d| abs.parent() == Some(resolve(&d).as_path()))
        })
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

    #[cfg(feature = "rust")]
    #[test]
    fn phan_cfg_test_cua_rust_tinh_la_test_va_safety_o_dong_tren() {
        let (_d, e) = engine();
        let text = "fn f() -> u8 {\n    let v = g().unwrap();\n    // SAFETY: p trỏ tới u8 còn sống.\n    unsafe { *p }\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { g().unwrap(); }\n}\n";
        let f = e.scan_text("src/a.rs", text, Stage::Ci);
        let got: Vec<(&str, usize)> = f.iter().map(|f| (f.rule_id.as_str(), f.line)).collect();
        // `.unwrap()` trong phần `#[cfg(test)]` không bị bắt (luật chỉ áp cho code nguồn).
        assert_eq!(got, vec![("rust.unwrap", 2)]);
        let f = e.scan_text("src/a.rs", "fn f() {\n    unsafe { *p }\n}\n", Stage::Ci);
        assert_eq!(f[0].rule_id, "rust.unsafe-without-safety");
    }

    #[test]
    fn ngon_ngu_chua_co_module_van_chay_luat_chung() {
        let (d, e) = engine();
        let ids = |rel: &str, text: &str| -> Vec<String> {
            e.scan_text(rel, text, Stage::Ci)
                .into_iter()
                .map(|f| f.rule_id)
                .collect()
        };
        // Ghép lúc chạy để chính file này không chứa chuỗi khoá.
        let key = &format!("-----BEGIN RSA {}-----\n", "PRIVATE KEY");
        for rel in [
            "App/Main.swift",
            "lib/main.dart",
            "src/a.cpp",
            "Makefile",
            "bin/deploy",
            "x.ex",
        ] {
            assert!(
                ids(rel, key).contains(&"universal.secret.private-key".to_string()),
                "{rel} không chạy luật bí mật"
            );
        }
        // Comment theo kiểu của từng họ ngôn ngữ: luật comment chạy, luật code không bắt nhầm comment.
        assert!(
            ids("a.swift", "// TODO: implement this\n")
                .iter()
                .any(|i| i == "universal.ai.todo-implement")
        );
        // Lockfile, nhị phân: không quét.
        assert!(ids("Gemfile.lock", key).is_empty());
        assert!(ids("logo.PNG", key).is_empty());
        // File không đuôi nhưng là nhị phân trên đĩa: bỏ qua khi đọc.
        std::fs::write(
            d.path().join("tool"),
            [b"\x7fELF\0\0".as_slice(), key.as_bytes()].concat(),
        )
        .unwrap();
        assert!(matches!(
            e.read_source("tool").unwrap(),
            Source::Unsupported
        ));
        std::fs::write(d.path().join("deploy"), key).unwrap();
        assert!(matches!(e.read_source("deploy").unwrap(), Source::Text(_)));
    }

    #[test]
    fn allow_can_ly_do_va_khong_nhan_sao_tron() {
        let (_d, e) = engine();
        let has = |text: &str, stage: Stage, id: &str| {
            e.scan_text("a.rb", text, stage)
                .iter()
                .any(|f| f.rule_id == id)
        };
        let ok =
            "# aiguard-allow ruby.rescue-nil -- giá trị tuỳ chọn từ API cũ\nx = foo rescue nil\n";
        assert!(!has(ok, Stage::Ci, "ruby.rescue-nil"));
        let group = "x = foo rescue nil # aiguard-allow ruby.* -- nhóm ruby\n";
        assert!(!has(group, Stage::Ci, "ruby.rescue-nil"));
        for bad in [
            "x = foo rescue nil # aiguard-allow ruby.rescue-nil\n",
            "x = foo rescue nil # aiguard-allow * -- tắt hết\n",
            "x = foo rescue nil # aiguard-allow r* -- tiền tố lạ\n",
        ] {
            assert!(has(bad, Stage::Ci, "ruby.rescue-nil"), "{bad}");
        }
        // Dòng allow luôn bị bắt ở edit / session, kể cả khi tự allow chính nó.
        let selfallow = "# aiguard-allow universal.bypass.aiguard-allow -- x y z\n";
        assert!(has(
            selfallow,
            Stage::Edit,
            "universal.bypass.aiguard-allow"
        ));
        assert!(has(
            selfallow,
            Stage::Session,
            "universal.bypass.aiguard-allow"
        ));
    }

    #[test]
    fn luat_chi_chay_dung_stage_va_loai_file() {
        let (_d, e) = engine();
        let allow = "# aiguard-allow x -- lý do dài\n";
        let ids = |stage| -> Vec<String> {
            e.scan_text("a.rb", allow, stage)
                .into_iter()
                .map(|f| f.rule_id)
                .collect()
        };
        assert_eq!(ids(Stage::Edit), vec!["universal.bypass.aiguard-allow"]);
        assert_eq!(
            ids(Stage::Commit),
            vec!["universal.bypass.aiguard-allow-commit"]
        );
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
    fn tai_lieu_chi_chiu_luat_bi_mat() {
        let (_d, e) = engine();
        let doc = format!(
            "Dùng `# aiguard-allow ruby.x -- lý do dài`\nrequests.get(u, verify{}False)  # đừng làm\nkey = AKIA{}\n",
            "=", "Z2Z3Z4Z5Z6Z7Z2Z3"
        );
        let ids: Vec<String> = e
            .scan_text("README.md", &doc, Stage::Session)
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert_eq!(ids, ["universal.secret.aws-access-key"]);
    }

    /// Token SendGrid: ví dụ dựng lúc chạy (viết thẳng trong rules/*.yml thì push protection của
    /// GitHub coi là key thật và chặn push).
    #[test]
    fn bat_token_sendgrid() {
        let (_d, e) = engine();
        let token = format!("SG.{}.{}", "a1".repeat(11), "b2c".repeat(14) + "d");
        let ids: Vec<String> = e
            .scan_text(
                "app/mailer.rb",
                &format!("KEY = \"{token}\"\n"),
                Stage::Session,
            )
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert!(
            ids.iter().any(|i| i == "universal.secret.saas-token"),
            "{ids:?}"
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
    fn phat_hien_bot_test() {
        let (_d, e) = engine();
        let old = "describe X do\n  it 'a' do\n    expect(1).to eq 1\n  end\n  it 'b' do\n    expect(2).to eq 2\n  end\nend\n";
        let new = "describe X do\n  it 'a' do\n    expect(1).to eq 1\n  end\nend\n";
        let f = e
            .test_shrink("spec/x_spec.rb", new, old, Stage::Edit)
            .unwrap();
        assert_eq!(
            (f.rule_id.as_str(), f.severity),
            ("universal.test.removed", Severity::Error)
        );
        let f = e
            .test_shrink("spec/x_spec.rb", new, old, Stage::Commit)
            .unwrap();
        assert_eq!(f.severity, Severity::Warning);
        assert!(
            e.test_shrink("spec/x_spec.rb", old, new, Stage::Edit)
                .is_none()
        );
        assert!(e.test_shrink("app/x.rb", new, old, Stage::Edit).is_none());
    }

    #[test]
    fn workspace_rieng_ngon_ngu_va_version() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join(".aiguard.yml"),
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
            "versions: {rails: \"bảy\"}",
        ] {
            let d = tempfile::tempdir().unwrap();
            std::fs::write(d.path().join(".aiguard.yml"), bad).unwrap();
            assert!(Engine::load(d.path()).is_err(), "{bad}");
        }
    }

    #[test]
    fn duong_dan_bao_ve_khong_lach_duoc() {
        let (d, e) = engine();
        let root = d.path();
        std::fs::create_dir_all(root.join("app")).unwrap();
        assert_eq!(
            e.relative(&root.join("a/b.rb").to_string_lossy())
                .as_deref(),
            Some("a/b.rb")
        );
        assert_eq!(e.relative("/etc/passwd"), None);
        for raw in [
            ".aiguard.yml",
            "./.aiguard.yml",
            "app/../.aiguard.yml",
            ".AIGuard.yml",
            ".aiguard/rules/x.yml",
            ".aiguard/baseline.json",
            "sub/repo/.aiguard.yml",
            ".git/config",
            ".git/hooks/pre-commit",
        ] {
            assert!(e.is_protected_at(raw, root), "{raw}");
        }
        assert!(e.is_protected_at(&root.join("app/../.mcp.json").to_string_lossy(), root));
        // Gốc repo đi qua symlink vẫn nhận ra file bảo vệ.
        #[cfg(unix)]
        {
            let link = tempfile::tempdir().unwrap();
            let l = link.path().join("r");
            std::os::unix::fs::symlink(root, &l).unwrap();
            assert!(e.is_protected_at(&l.join(".aiguard.yml").to_string_lossy(), root));
            assert_eq!(
                e.relative(&l.join("app/x.rb").to_string_lossy()).as_deref(),
                Some("app/x.rb")
            );
        }
        assert!(!e.is_protected_at("app/x.rb", root));
        assert!(e.is_sensitive_at(".env", root));
        assert!(e.is_sensitive_at("config/master.key", root));
        assert!(!e.is_sensitive_at(".env.example", root));
        assert!(!e.is_sensitive_at("id_rsa.pub", root));
        assert!(e.is_ignored("vendor/bundle/x.rb"));
        assert!(e.is_ignored("web/node_modules/x/i.js"));
    }

    #[test]
    fn worktree_phu_dung_cau_hinh_cua_worktree_chinh() {
        let d = crate::git::testutil::repo();
        let main = resolve(d.path());
        std::fs::write(main.join("a.txt"), "x\n").unwrap();
        crate::git::testutil::git(&main, &["add", "a.txt"]);
        crate::git::testutil::git(&main, &["commit", "-qm", "i"]);
        // `.aiguard.yml` và luật dự án không commit (untracked): không đi theo `git worktree add`.
        std::fs::write(main.join(".aiguard.yml"), "max_file_bytes: 1234\n").unwrap();
        std::fs::create_dir_all(main.join(".aiguard/rules")).unwrap();
        std::fs::write(
            main.join(".aiguard/rules/project.yml"),
            "rules:\n  - id: project.x.no-foo\n    pattern: 'FOO'\n    message: m\n    examples: {bad: ['FOO'], good: ['bar']}\n",
        )
        .unwrap();
        let wt_parent = tempfile::tempdir().unwrap();
        let wt = resolve(wt_parent.path()).join("wt");
        crate::git::testutil::git(&main, &["worktree", "add", "-q", wt.to_str().unwrap()]);
        let e = Engine::load(&wt).unwrap();
        assert_eq!(e.cfg.max_file_bytes, 1234);
        assert_eq!(e.cfg_home, main);
        assert!(e.rules.iter().any(|r| r.def.id == "project.x.no-foo"));
        assert!(e.cfg_note().unwrap().contains("worktree chính"));
        // Worktree có cấu hình riêng thì dùng của nó.
        std::fs::write(wt.join(".aiguard.yml"), "max_file_bytes: 99\n").unwrap();
        let e = Engine::load(&wt).unwrap();
        assert_eq!((e.cfg.max_file_bytes, e.cfg_note()), (99, None));
        // Repo thường: không có ghi chú.
        assert!(Engine::load(&main).unwrap().cfg_note().is_none());
    }

    #[test]
    fn rules_dir_rieng_cung_duoc_bao_ve() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(".aiguard.yml"), "rules_dir: guard-rules\n").unwrap();
        let e = Engine::load(d.path()).unwrap();
        assert!(e.is_protected_at("guard-rules/a.yml", d.path()));
    }

    #[test]
    fn file_khong_phai_utf8_van_duoc_quet() {
        let (d, e) = engine();
        std::fs::write(d.path().join("sj.rb"), b"x = g rescue nil # \x82\xa0\n").unwrap();
        let scan = e.scan_all(Stage::Ci).unwrap();
        assert!(scan.findings.iter().any(|f| f.file == "sj.rb"));
    }
}
