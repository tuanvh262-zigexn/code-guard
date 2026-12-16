//! `.codeguard.yml` ở gốc repo. Không có file thì dùng mặc định; file sai là lỗi.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

pub const CONFIG_FILE: &str = ".codeguard.yml";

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
    /// File AI không được sửa (chỉ người sửa tay).
    pub protected_paths: Vec<String>,
    /// Đổi mức luật: `id` hoặc tiền tố `id.*` -> off | warning | error.
    pub severity: BTreeMap<String, Level>,
    /// Version runtime / framework của dự án (`init` tự điền): ruby, rails, node, python...
    pub versions: BTreeMap<String, String>,
    /// Thư mục con có ngôn ngữ / version riêng (monorepo). File thuộc workspace sâu nhất chứa nó;
    /// file ngoài mọi workspace dùng `languages` / `versions` ở trên.
    pub workspaces: Vec<WorkspaceConfig>,
    pub max_file_bytes: u64,
    pub bash_guard: BashGuard,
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
            rules_dir: ".codeguard/rules".into(),
            baseline: ".codeguard/baseline.json".into(),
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
                CONFIG_FILE,
                ".codeguard/**",
                ".claude/settings.json",
                ".claude/settings.local.json",
                ".mcp.json",
                ".git/hooks/**",
                ".githooks/**",
            ]
            .map(String::from)
            .to_vec(),
            severity: BTreeMap::new(),
            versions: BTreeMap::new(),
            workspaces: Vec::new(),
            max_file_bytes: 1_000_000,
            bash_guard: BashGuard::default(),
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
        serde_yaml::from_str(&text).with_context(|| format!("{} sai cấu trúc", path.display()))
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
}
