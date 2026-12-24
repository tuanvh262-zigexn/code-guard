//! `.aiguard.yml` ở gốc repo. Không có file thì dùng mặc định; file sai là lỗi.

use crate::rule::Stage;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

pub const CONFIG_FILE: &str = ".aiguard.yml";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Off,
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    /// Module ngôn ngữ dùng trong dự án (ruby, javascript, python, go, php).
    /// Bỏ trống = mọi module có trong bản build. Luật chung (universal) luôn chạy.
    pub languages: Option<Vec<String>>,
    /// Thư mục luật riêng của dự án (*.yml).
    pub rules_dir: String,
    pub baseline: String,
    /// Glob bỏ qua khi quét (ngoài .gitignore).
    pub ignore: Vec<String>,
    /// File AI không được sửa (chỉ người sửa tay). So với cả đường dẫn tuyệt đối, không phân biệt hoa/thường.
    pub protected_paths: Vec<String>,
    /// File chứa bí mật: AI không được ghi, không được `git add`, pre-commit chặn commit.
    pub sensitive_paths: Vec<String>,
    /// Ngoại lệ của `sensitive_paths` (file mẫu, khoá công khai).
    pub sensitive_allow: Vec<String>,
    /// Đổi mức luật: `id` hoặc tiền tố `id.*` -> off | warning | error.
    pub severity: BTreeMap<String, Level>,
    /// Version runtime / framework của dự án (`init` tự điền): ruby, rails, node, python...
    pub versions: BTreeMap<String, String>,
    /// Thư mục con có ngôn ngữ / version riêng (monorepo). File thuộc workspace sâu nhất chứa nó;
    /// file ngoài mọi workspace dùng `languages` / `versions` ở trên.
    pub workspaces: Vec<WorkspaceConfig>,
    /// File lớn hơn mức này không được quét (báo rõ là bỏ qua).
    pub max_file_bytes: u64,
    /// Pre-commit cảnh báo file lớn hơn mức này hoặc file nhị phân.
    pub max_commit_bytes: u64,
    pub bash_guard: BashGuard,
    /// Hook Stop hỏi AI các câu hỏi review khi diff chạm vùng rủi ro (mỗi checkpoint / file một lần).
    /// Tắt riêng một checkpoint: `severity: {review.cache: off}`.
    pub review_on_stop: bool,
    /// AI Read nguyên một file code dài hơn số dòng này thì bị chặn, phải xem outline rồi đọc đúng
    /// đoạn (tiết kiệm token). 0 = tắt.
    pub read_outline_lines: usize,
    /// Linter thật của dự án chạy trên file đã đổi (chỉ giữ lỗi ở dòng mới), để khớp CI.
    pub linters: Vec<LinterConfig>,
    /// Thư mục (hoặc glob) chứa code dùng chung nên tái sử dụng (helper, service, component,
    /// composable...), tương đối từ gốc repo: `aiguard_find_reuse` / `aiguard_context` xếp symbol ở
    /// đây lên trước. Đường dẫn phải tồn tại.
    pub reuse_roots: Vec<String>,
    /// File mẫu chuẩn theo vai trò (`controller: app/controllers/users_controller.rb`):
    /// `aiguard_context` đưa cho AI khi tạo file cùng vai trò. File phải tồn tại.
    pub golden_examples: BTreeMap<String, String>,
    /// Ngưỡng độ phức tạp của hàm (chỉ báo hàm mới hoặc hàm bị làm tệ hơn).
    pub complexity: ComplexityConfig,
    /// Code mới chép lại một khối đã có trong repo.
    pub duplicate: DuplicateConfig,
    /// Hàm / class / hằng mới thêm mà không chỗ nào dùng.
    pub deadcode: DeadcodeConfig,
    /// Regex nhận ra lệnh chạy test của dự án (thêm vào danh sách mặc định). Hook Stop hỏi lại khi
    /// code được sửa sau lần chạy test cuối của phiên.
    pub test_commands: Vec<String>,
}

/// Lệnh chạy test thường gặp (so với cả lệnh Bash).
pub const DEFAULT_TEST_COMMANDS: &[&str] = &[
    r"\b(rspec|pytest|jest|vitest|phpunit|minitest|mocha|ava|karma)\b",
    r"\bcargo\s+(test|nextest)\b",
    r"\bgo\s+test\b",
    r"\b(npm|yarn|pnpm|bun)\s+(run\s+)?test\b",
    r"\b(rails|rake|mix|dotnet|gradle|mvn)\s+test\b",
    r"\brake\s+spec\b",
    r"\bpython[0-9.]*\s+-m\s+(pytest|unittest)\b",
];

/// Ngưỡng độ phức tạp của một hàm. Vượt ngưỡng chỉ bị báo khi hàm mới, hoặc số đo tăng so với bản
/// trước (hàm cũ đã lớn mà không bị làm tệ hơn thì không báo).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ComplexityConfig {
    /// Độ phức tạp vòng (1 + số nhánh if / loop / case / && ...).
    pub max_cc: usize,
    /// Số tầng if / loop / switch / try lồng nhau.
    pub max_nesting: usize,
    /// Số dòng của hàm.
    pub max_fn_lines: usize,
    pub max_params: usize,
    /// off | warning | error. `severity:` theo id (`quality.complexity.*`) vẫn ghi đè được.
    pub severity: Level,
    /// Glob file không đo (migration dài là bình thường), ngoài file test và `ignore`.
    pub exclude: Vec<String>,
}

/// Glob mặc định của file không xét độ phức tạp / trùng lặp: migration, code sinh tự động.
fn generated_globs() -> Vec<String> {
    [
        "**/db/**",
        "**/migrate/**",
        "**/migrations/**",
        "**/*.min.*",
        "**/*.generated.*",
        "**/generated/**",
    ]
    .map(String::from)
    .to_vec()
}

impl Default for ComplexityConfig {
    fn default() -> Self {
        Self {
            max_cc: 15,
            max_nesting: 4,
            max_fn_lines: 80,
            max_params: 6,
            severity: Level::Warning,
            exclude: generated_globs(),
        }
    }
}

/// Ghi đè ngưỡng độ phức tạp cho một workspace (trường bỏ trống lấy của gốc).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ComplexityPatch {
    pub max_cc: Option<usize>,
    pub max_nesting: Option<usize>,
    pub max_fn_lines: Option<usize>,
    pub max_params: Option<usize>,
    pub severity: Option<Level>,
}

impl ComplexityPatch {
    fn apply(&self, base: &ComplexityConfig) -> ComplexityConfig {
        ComplexityConfig {
            max_cc: self.max_cc.unwrap_or(base.max_cc),
            max_nesting: self.max_nesting.unwrap_or(base.max_nesting),
            max_fn_lines: self.max_fn_lines.unwrap_or(base.max_fn_lines),
            max_params: self.max_params.unwrap_or(base.max_params),
            severity: self.severity.unwrap_or(base.severity),
            exclude: base.exclude.clone(),
        }
    }
}

/// Phát hiện code mới trùng một khối đã có (so theo token, đổi tên biến / giá trị vẫn nhận ra).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DuplicateConfig {
    /// Khối trùng phải dài ít nhất chừng này dòng...
    pub min_lines: usize,
    /// ...và chừng này token (bỏ khoảng trắng / comment).
    pub min_tokens: usize,
    /// Khối giống hơn chừng này chỗ khác là khuôn mẫu chung của dự án (khai báo field GraphQL,
    /// task rake cùng dạng...), không phải chép một đoạn cụ thể: không báo.
    pub max_matches: usize,
    /// Glob file không xét (migration, code sinh tự động...), ngoài file test và `ignore`.
    pub exclude: Vec<String>,
    pub severity: Level,
}

impl Default for DuplicateConfig {
    fn default() -> Self {
        Self {
            min_lines: 8,
            min_tokens: 50,
            max_matches: 3,
            exclude: generated_globs(),
            severity: Level::Warning,
        }
    }
}

/// Code chết do thay đổi thêm vào: symbol mới mà cả repo không chỗ nào dùng.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeadcodeConfig {
    pub severity: Level,
    /// Glob file là điểm vào (framework gọi theo quy ước): symbol trong đó không bị báo.
    pub entrypoints: Vec<String>,
    /// Tên hàm framework / ngôn ngữ tự gọi (`initialize`, `perform`, `mounted`...).
    pub entry_names: Vec<String>,
}

/// File điểm vào mặc định: framework gọi theo quy ước (route, job, migration, trang...).
const ENTRYPOINTS: &[&str] = &[
    // Chung
    "**/main.*",
    "**/*.config.*",
    "**/bin/**",
    "**/cmd/**",
    "**/script/**",
    "**/scripts/**",
    "**/config/**",
    "**/db/**",
    "**/migrations/**",
    "**/migrate/**",
    // Rails: action, job, mailer, helper view, channel, GraphQL, rake, admin
    "**/app/controllers/**",
    "**/app/jobs/**",
    "**/app/workers/**",
    "**/app/sidekiq/**",
    "**/app/mailers/**",
    "**/app/helpers/**",
    "**/app/channels/**",
    "**/app/graphql/**",
    "**/app/admin/**",
    // Gem suy ra class theo tên model / option (draper, AMS, pundit, validates, simple_form)
    "**/app/decorators/**",
    "**/app/serializers/**",
    "**/app/policies/**",
    "**/app/validators/**",
    "**/app/inputs/**",
    "**/app/views/**",
    "**/lib/tasks/**",
    "**/*.rake",
    "**/Rakefile",
    "**/*.gemspec",
    // Vue / React / Nuxt / Next: trang, router, store, plugin, middleware
    "**/pages/**",
    "**/views/**",
    "**/router/**",
    "**/routes/**",
    "**/layouts/**",
    "**/plugins/**",
    "**/middleware/**",
    "**/store/**",
    "**/stores/**",
    // Python / PHP (Laravel)
    "**/__init__.py",
    "**/manage.py",
    "**/conftest.py",
    "**/app/Http/Controllers/**",
    "**/app/Console/**",
    "**/app/Providers/**",
    // Rust
    "**/build.rs",
    "**/src/lib.rs",
];

/// Tên hàm mặc định mà framework / ngôn ngữ tự gọi.
const ENTRY_NAMES: &[&str] = &[
    // Ruby / Rails
    "initialize",
    "call",
    "perform",
    "resolve",
    "to_s",
    "to_str",
    "to_h",
    "to_hash",
    "to_a",
    "to_ary",
    "to_json",
    "to_param",
    "as_json",
    "inspect",
    "each",
    "method_missing",
    "respond_to_missing?",
    "eql?",
    "hash",
    "coerce",
    "up",
    "down",
    "change",
    "included",
    "extended",
    "inherited",
    "prepended",
    // JS / Vue / React
    "constructor",
    "render",
    "setup",
    "data",
    "beforeCreate",
    "created",
    "beforeMount",
    "mounted",
    "beforeUpdate",
    "updated",
    "beforeDestroy",
    "destroyed",
    "beforeUnmount",
    "unmounted",
    "activated",
    "deactivated",
    "errorCaptured",
    "beforeRouteEnter",
    "beforeRouteUpdate",
    "beforeRouteLeave",
    "asyncData",
    "fetch",
    "head",
    "componentDidMount",
    "componentDidUpdate",
    "componentWillUnmount",
    "shouldComponentUpdate",
    "getDerivedStateFromProps",
    "getSnapshotBeforeUpdate",
    "componentDidCatch",
    // Go / Python / PHP / Rust
    "main",
    "init",
    "ServeHTTP",
    "String",
    "Error",
    "handle",
    "boot",
    "register",
    "run",
    "setUp",
    "tearDown",
    "fmt",
    "drop",
    "default",
    "from",
    "deref",
    "next",
];

impl Default for DeadcodeConfig {
    fn default() -> Self {
        Self {
            severity: Level::Warning,
            entrypoints: ENTRYPOINTS.iter().map(|s| s.to_string()).collect(),
            entry_names: ENTRY_NAMES.iter().map(|s| s.to_string()).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinterConfig {
    /// Tên ngắn; lỗi mang id `linter.<name>`.
    pub name: String,
    /// Lệnh dạng mảng (không qua shell). `{files}` = chỗ đặt danh sách file; không có thì nối vào cuối.
    pub run: Vec<String>,
    /// Glob file linter nhận (tính từ `cwd`).
    pub files: Vec<String>,
    /// Thư mục chạy lệnh, tương đối từ gốc repo (workspace con). Mặc định: gốc.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Linter chạy trong container in đường dẫn tuyệt đối của container: thư mục ứng với `cwd`
    /// trong container (ví dụ `/var/www/app/current`) để ánh xạ về file trong repo.
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default = "linter_stages")]
    pub stages: Vec<Stage>,
    #[serde(default = "linter_timeout")]
    pub timeout_secs: u64,
    /// `false`: không truyền danh sách file (linter tự tìm phần thay đổi).
    #[serde(default = "yes")]
    pub append_files: bool,
}

fn linter_stages() -> Vec<Stage> {
    vec![Stage::Session, Stage::Commit, Stage::Ci]
}

fn linter_timeout() -> u64 {
    300
}

pub(crate) fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceConfig {
    /// Đường dẫn tương đối từ gốc repo, ví dụ `backend` hoặc `apps/web`.
    pub path: String,
    /// Bỏ trống = dùng `languages` ở gốc.
    #[serde(default)]
    pub languages: Option<Vec<String>>,
    /// Ghép đè lên `versions` ở gốc.
    #[serde(default)]
    pub versions: BTreeMap<String, String>,
    /// Như `reuse_roots` ở gốc nhưng tương đối từ thư mục workspace; cộng thêm vào danh sách gốc.
    #[serde(default)]
    pub reuse_roots: Vec<String>,
    /// Như `golden_examples` ở gốc, đường dẫn tương đối từ thư mục workspace; áp cho file trong
    /// workspace này (đè vai trò trùng tên của gốc).
    #[serde(default)]
    pub golden_examples: BTreeMap<String, String>,
    /// Ngưỡng độ phức tạp riêng (trường bỏ trống lấy của gốc).
    #[serde(default)]
    pub complexity: Option<ComplexityPatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BashGuard {
    pub enabled: bool,
    /// Regex lệnh được phép dù khớp luật chặn (so với cả câu lệnh).
    pub allow: Vec<String>,
    /// Luật chặn thêm của dự án.
    pub deny: Vec<DenyRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyRule {
    pub pattern: String,
    pub message: String,
}

/// File chứa bí mật luôn được coi là nhạy cảm, cộng thêm vào `sensitive_paths` của dự án (cấu hình
/// không bỏ được): credentials của cloud / registry / git ở thư mục home, khoá riêng, két mật khẩu.
pub const CORE_SENSITIVE: &[&str] = &[
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/id_rsa*",
    "**/id_dsa*",
    "**/id_ecdsa*",
    "**/id_ed25519*",
    "**/*_rsa",
    "**/*_ed25519",
    "**/*_ecdsa",
    "**/.aws/credentials",
    "**/.aws/sso/cache/**",
    "**/.aws/cli/cache/**",
    "**/.config/gcloud/**",
    "**/.gcp/**",
    "**/.kube/config*",
    "**/.docker/config.json",
    "**/.config/gh/hosts.yml",
    "**/.npmrc",
    "**/.pypirc",
    "**/.git-credentials",
    "**/.netrc",
    "**/.pgpass",
    "**/.my.cnf",
    "**/*.ovpn",
    "**/*.kdbx",
    "**/.claude/.credentials.json",
    "**/.codex/auth.json",
];

/// Cấu hình lint / test / CI: AI sửa thì hỏi người dùng (hay bị nới để lỗi "biến mất").
pub const QUALITY_CONFIG: &[&str] = &[
    "**/.rubocop*.yml",
    "**/.eslintrc*",
    "**/eslint.config.*",
    "**/.github/workflows/**",
    "**/.gitlab-ci.yml",
    "**/.circleci/**",
    "**/jest.config.*",
    "**/vitest.config.*",
    "**/.rspec",
    "**/.simplecov",
    "**/phpunit.xml*",
    "**/pytest.ini",
    "**/.golangci.y*ml",
    "**/.prettierrc*",
    "**/.stylelintrc*",
    "**/biome.json",
    "**/Jenkinsfile",
    "**/bitbucket-pipelines.yml",
    "**/clippy.toml",
    "**/rustfmt.toml",
];

/// File AI không được sửa, mặc định (cấu hình guard / hook / MCP).
const PROTECTED_PATHS: &[&str] = &[
    "**/.aiguard.yml",
    "**/.aiguard/**",
    // Cấu hình của KirsiYin/code-guard (`codeguard`) khi chạy chung một repo.
    "**/.codeguard.yml",
    "**/.codeguard/**",
    "**/.claude/settings.json",
    "**/.claude/settings.local.json",
    "**/.mcp.json",
    // Đăng ký MCP server mức người dùng của Claude Code.
    "**/.claude.json",
    "**/.git/hooks/**",
    "**/.git/config",
    // File trạng thái của aiguard trong thư mục git (câu hỏi review đã hỏi, cache linter).
    "**/.git/aiguard-*",
    // Worktree: file trạng thái nằm trong `.git/worktrees/<tên>/` của repo chính.
    "**/.git/worktrees/*/aiguard-*",
    // Trạng thái theo phiên (file phiên đã ghi, mốc lệnh Bash): `~/.cache/aiguard/sessions/`.
    "**/.cache/aiguard/**",
    "**/.githooks/**",
    "**/.husky/**",
    "**/.claude/hooks/**",
    "**/.pre-commit-config.yaml",
];

impl Default for Config {
    fn default() -> Self {
        Self {
            version: 1,
            languages: None,
            rules_dir: ".aiguard/rules".into(),
            baseline: ".aiguard/baseline.json".into(),
            ignore: [
                "**/vendor/**",
                "**/node_modules/**",
                "**/tmp/**",
                "**/log/**",
                "**/dist/**",
                "**/build/**",
                "**/target/**",
                "**/coverage/**",
                "**/*.min.js",
            ]
            .map(String::from)
            .to_vec(),
            protected_paths: PROTECTED_PATHS.iter().map(|s| s.to_string()).collect(),
            sensitive_paths: [
                "**/.env",
                "**/.env.*",
                "**/*.pem",
                "**/*.key",
                "**/*.p12",
                "**/*.pfx",
                "**/*.jks",
                "**/*.keystore",
                "**/id_rsa*",
                "**/id_ecdsa*",
                "**/id_ed25519*",
                "**/credentials.json",
                "**/*service-account*.json",
                "**/.netrc",
                "**/.pgpass",
            ]
            .map(String::from)
            .to_vec(),
            sensitive_allow: [
                "**/*.example",
                "**/*.sample",
                "**/*.template",
                "**/*.dist",
                "**/*.pub",
                "**/*.tpl",
                "**/*.defaults",
            ]
            .map(String::from)
            .to_vec(),
            severity: BTreeMap::new(),
            versions: BTreeMap::new(),
            workspaces: Vec::new(),
            max_file_bytes: 1_000_000,
            max_commit_bytes: 5_000_000,
            bash_guard: BashGuard::default(),
            review_on_stop: true,
            read_outline_lines: 400,
            linters: Vec::new(),
            reuse_roots: Vec::new(),
            golden_examples: BTreeMap::new(),
            complexity: ComplexityConfig::default(),
            duplicate: DuplicateConfig::default(),
            deadcode: DeadcodeConfig::default(),
            test_commands: Vec::new(),
        }
    }
}

impl Default for BashGuard {
    fn default() -> Self {
        Self {
            enabled: true,
            allow: Vec::new(),
            deny: Vec::new(),
        }
    }
}

impl Config {
    pub fn load(root: &Path) -> Result<Self> {
        let path = config_home(root).join(CONFIG_FILE);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)?;
        let cfg: Self = serde_yaml::from_str(strip_bom(&text))
            .with_context(|| format!("{} sai cấu trúc", path.display()))?;
        inside_repo(&cfg.rules_dir, "rules_dir")?;
        inside_repo(&cfg.baseline, "baseline")?;
        Ok(cfg)
    }

    /// Mức hiệu lực của luật: khớp đúng id trước, rồi tiền tố dài nhất (`ruby.*`).
    pub fn level_for(&self, rule_id: &str) -> Option<Level> {
        if let Some(l) = self.severity.get(rule_id) {
            return Some(*l);
        }
        self.severity
            .iter()
            .filter_map(|(k, l)| {
                k.strip_suffix('*')
                    .filter(|p| rule_id.starts_with(p))
                    .map(|p| (p.len(), *l))
            })
            .max_by_key(|(len, _)| *len)
            .map(|(_, l)| l)
    }
}

impl Config {
    /// Ngưỡng độ phức tạp áp cho file `rel`: của workspace sâu nhất chứa nó có ghi đè, không thì của gốc.
    pub fn complexity_for(&self, rel: &str) -> ComplexityConfig {
        self.workspaces
            .iter()
            .filter_map(|w| {
                let path = w.path.trim().trim_start_matches("./").trim_end_matches('/');
                let inside = rel
                    .strip_prefix(path)
                    .is_some_and(|r| r.is_empty() || r.starts_with('/'));
                (inside && !path.is_empty()).then_some((path.len(), w.complexity.as_ref()?))
            })
            .max_by_key(|(len, _)| *len)
            .map_or_else(
                || self.complexity.clone(),
                |(_, p)| p.apply(&self.complexity),
            )
    }
}

/// Đường dẫn tương đối nằm trong repo (không `..`, không tuyệt đối); trả về dạng chuẩn `a/b`.
pub fn inside_repo(raw: &str, what: &str) -> Result<String> {
    let p = raw
        .trim()
        .trim_start_matches("./")
        .trim_end_matches('/')
        .to_string();
    if p.is_empty()
        || p.starts_with('/')
        || p.contains('\\')
        || p.split('/')
            .any(|seg| seg == ".." || seg == "." || seg.is_empty())
    {
        bail!(
            "{what}: đường dẫn `{raw}` không hợp lệ (cần đường dẫn tương đối trong repo, ví dụ `backend`)"
        );
    }
    Ok(p)
}

/// Thư mục chứa cấu hình (`.aiguard.yml`, `rules_dir`, `baseline`) cho repo ở `root`: chính `root`;
/// worktree phụ (`git worktree add`) chưa có `.aiguard.yml` riêng thì dùng của worktree chính, vì
/// `.aiguard.yml` thường không commit nên không đi theo worktree, còn AI không được chép nó sang.
pub fn config_home(root: &Path) -> std::path::PathBuf {
    if root.join(CONFIG_FILE).exists() {
        return root.to_path_buf();
    }
    match crate::git::main_worktree(root) {
        Ok(Some(main)) if main.join(CONFIG_FILE).is_file() => main,
        _ => root.to_path_buf(),
    }
}

/// Bỏ BOM UTF-8 ở đầu file (Notepad / PowerShell trên Windows hay ghi kèm); serde không chịu BOM.
pub fn strip_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn muc_theo_tien_to_dai_nhat() {
        let mut c = Config::default();
        c.severity.insert("ruby.*".into(), Level::Warning);
        c.severity.insert("ruby.rails.*".into(), Level::Off);
        c.severity.insert("ruby.rails.raw-sql".into(), Level::Error);
        assert_eq!(c.level_for("ruby.debugger"), Some(Level::Warning));
        assert_eq!(c.level_for("ruby.rails.html-safe"), Some(Level::Off));
        assert_eq!(c.level_for("ruby.rails.raw-sql"), Some(Level::Error));
        assert_eq!(c.level_for("universal.x"), None);
    }

    #[test]
    fn duong_dan_phai_trong_repo() {
        assert_eq!(inside_repo("./apps/web/", "x").unwrap(), "apps/web");
        for bad in ["../x", "/etc", "a/../b", "", ".", "a//b"] {
            assert!(inside_repo(bad, "x").is_err(), "{bad}");
        }
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(CONFIG_FILE), "baseline: ../pwn.json\n").unwrap();
        assert!(Config::load(d.path()).is_err());
    }
}
