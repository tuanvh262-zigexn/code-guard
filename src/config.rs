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
            protected_paths: [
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
                "**/.githooks/**",
                "**/.husky/**",
                "**/.claude/hooks/**",
                "**/.pre-commit-config.yaml",
            ]
            .map(String::from)
            .to_vec(),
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
        let path = root.join(CONFIG_FILE);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)?;
        let cfg: Self = serde_yaml::from_str(&text)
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
