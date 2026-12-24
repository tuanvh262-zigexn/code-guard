//! Kiểm tra chất lượng theo AST / token: độ phức tạp của hàm, code chép lại, code chết.
//!
//! Cùng nguyên tắc "chỉ chặn cái mới" với luật regex: chỉ báo hàm mới hoặc hàm bị làm phức tạp
//! hơn, khối code mới chép từ chỗ khác, symbol mới không ai dùng. Code cũ không bị báo.
//!
//! - Độ phức tạp: từng file (PreToolUse / PostToolUse / Stop / pre-commit / CI), so bản trước.
//! - Trùng lặp và code chết cần nhìn cả repo nên chỉ chạy khi dừng / pre-commit / `check`.

pub mod complexity;
pub mod deadcode;
pub mod duplicate;
pub mod yaml;

use crate::config::Level;
use crate::engine::{Engine, suppressed};
use crate::finding::{Finding, Severity, fingerprint};
use anyhow::{Context, Result};
use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Danh mục chung của các vi phạm chất lượng (hook Stop hỏi AI một lần cho mỗi cảnh báo loại này).
pub const CATEGORY: &str = "quality";

/// Một file trong thay đổi: nội dung mới, nội dung cũ (`None` = file mới), dòng mới.
pub struct Changed<'a> {
    pub path: &'a str,
    pub new: &'a str,
    pub old: Option<&'a str>,
    /// Số dòng (từ 1) thêm / sửa theo diff; `None` = mọi dòng là mới (file mới, chưa track).
    pub added: Option<BTreeSet<usize>>,
}

impl Changed<'_> {
    pub fn is_added(&self, line: usize) -> bool {
        self.added.as_ref().is_none_or(|s| s.contains(&line))
    }
}

/// GlobSet từ cấu hình (`what` để báo lỗi rõ chỗ sai).
pub fn globs(patterns: &[String], what: &str) -> Result<globset::GlobSet> {
    crate::engine::build_globs(patterns, what)
}

/// File test hoặc hạ tầng test (`spec/support`, `__mocks__`, fixture, factory): không đo độ phức
/// tạp, không xét trùng lặp / code chết; chỗ dùng trong đó tính là "chỉ test dùng".
pub fn is_test_path(rel: &str) -> bool {
    const DIRS: &[&str] = &[
        "spec",
        "test",
        "tests",
        "__tests__",
        "__mocks__",
        "testdata",
        "fixtures",
        "factories",
        "e2e",
        "cypress",
    ];
    rel.split('/').rev().skip(1).any(|seg| DIRS.contains(&seg))
        || crate::lang::detect(rel).is_some_and(|l| l.is_test_file(rel))
}

/// Khối test nằm ngay trong file code: module Rust có `#[cfg(test)]` / `#[cfg(all(test, ...))]`.
/// Trả các khoảng (dòng đầu, dòng cuối), tính từ 1; file khác trả rỗng.
pub fn inline_tests(rel: &str, text: &str) -> Result<Vec<(usize, usize)>> {
    if !rel.ends_with(".rs") || !text.contains("cfg(") {
        return Ok(Vec::new());
    }
    let Some(symbols) = crate::ast::symbols(rel, text) else {
        return Ok(Vec::new()); // bản build không có grammar Rust
    };
    let lines: Vec<&str> = text.lines().collect();
    Ok(symbols
        .with_context(|| format!("parse `{rel}`"))?
        .into_iter()
        .filter(|s| {
            let attrs = lines
                .get(s.start_line - 1..s.line - 1)
                .map(|l| l.join(" "))
                .unwrap_or_default();
            s.kind == crate::ast::Kind::Module && attrs.contains("cfg(") && attrs.contains("test")
        })
        .map(|s| (s.start_line, s.end_line))
        .collect())
}

/// Dòng `line` nằm trong một khoảng của `ranges`.
pub fn within(ranges: &[(usize, usize)], line: usize) -> bool {
    ranges.iter().any(|&(s, e)| s <= line && line <= e)
}

/// Ngữ cảnh chung: engine + nội dung đè của file đã đổi (pre-commit đọc từ index, không từ đĩa).
pub struct Ctx<'a> {
    pub engine: &'a Engine,
    pub overrides: HashMap<&'a str, &'a str>,
}

impl<'a> Ctx<'a> {
    pub fn new(engine: &'a Engine, changes: &'a [Changed<'a>]) -> Self {
        Self {
            engine,
            overrides: changes.iter().map(|c| (c.path, c.new)).collect(),
        }
    }

    /// Mức hiệu lực: `severity:` theo id trong cấu hình, không có thì mức của mục cấu hình.
    /// `None` = tắt.
    pub fn level(&self, id: &str, section: Level) -> Option<Severity> {
        level(self.engine, id, section)
    }
}

pub fn level(engine: &Engine, id: &str, section: Level) -> Option<Severity> {
    match engine.cfg.level_for(id).unwrap_or(section) {
        Level::Off => None,
        Level::Warning => Some(Severity::Warning),
        Level::Error => Some(Severity::Error),
    }
}

/// Vị trí của một vi phạm: file, nội dung mới của file, dòng (từ 1).
pub struct Site<'a> {
    pub path: &'a str,
    pub text: &'a str,
    pub line: usize,
}

/// Dựng vi phạm tại `site`; `aiguard-allow <id>` ở dòng đó hoặc dòng trên thì bỏ.
/// `key` là phần ổn định để lập vân tay (tên hàm...), không phụ thuộc số dòng.
pub fn finding(
    site: Site,
    id: &str,
    severity: Severity,
    key: &str,
    message: String,
    fix: &str,
) -> Option<Finding> {
    let Site { path, text, line } = site;
    let lines: Vec<&str> = text.lines().collect();
    let at = |n: usize| -> &str {
        n.checked_sub(1)
            .and_then(|i| lines.get(i))
            .map_or("", |l| l)
    };
    if suppressed(id, at(line)) || suppressed(id, at(line.saturating_sub(1))) {
        return None;
    }
    Some(Finding {
        rule_id: id.into(),
        severity,
        category: CATEGORY.into(),
        file: path.into(),
        line,
        snippet: at(line).trim().chars().take(160).collect(),
        message,
        fix: Some(fix.into()),
        fingerprint: fingerprint(id, path, key),
    })
}

/// Đọc song song mọi file văn bản trong repo thoả `want` (bỏ file bị `ignore`, quá
/// `max_file_bytes`, nhị phân), gọi `f(đường dẫn, nội dung)`; file đã đổi dùng nội dung trong
/// `overrides`. Trả các kết quả `Some` kèm đường dẫn, xếp theo đường dẫn.
pub fn repo_texts<T: Send>(
    ctx: &Ctx,
    want: impl Fn(&str) -> bool + Sync,
    f: impl Fn(&str, &str) -> Result<Option<T>> + Sync,
) -> Result<Vec<(String, T)>> {
    let engine = ctx.engine;
    let mut files: Vec<String> = engine
        .all_files()?
        .into_iter()
        .filter(|r| want(r))
        .collect();
    // File mới thêm vào index nhưng đã xoá khỏi đĩa vẫn có nội dung đè.
    for p in ctx.overrides.keys() {
        if want(p) && !files.iter().any(|f| f == p) {
            files.push((*p).to_string());
        }
    }
    let next = AtomicUsize::new(0);
    let out = Mutex::new(Vec::new());
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .clamp(1, 8);
    std::thread::scope(|s| -> Result<()> {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(|| -> Result<()> {
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(rel) = files.get(i) else {
                            return Ok(());
                        };
                        let owned;
                        let text = match ctx.overrides.get(rel.as_str()) {
                            Some(t) => *t,
                            None => match engine.read_text(rel)? {
                                Some(t) => {
                                    owned = t;
                                    &owned
                                }
                                // Quá `max_file_bytes` hoặc nhị phân: không xét.
                                None => continue,
                            },
                        };
                        if let Some(v) = f(rel, text)? {
                            out.lock()
                                .map_err(|_| anyhow::anyhow!("lỗi nội bộ: khoá kết quả hỏng"))?
                                .push((rel.clone(), v));
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join()
                .map_err(|_| anyhow::anyhow!("lỗi nội bộ (panic) khi đọc repo"))??;
        }
        Ok(())
    })?;
    let mut out = out
        .into_inner()
        .map_err(|_| anyhow::anyhow!("lỗi nội bộ: khoá kết quả hỏng"))?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Trùng lặp + code chết cho cả thay đổi (Stop / pre-commit / `check`).
pub fn check_changes(engine: &Engine, changes: &[Changed]) -> Result<Vec<Finding>> {
    if changes.is_empty() {
        return Ok(Vec::new());
    }
    let ctx = Ctx::new(engine, changes);
    let mut out = duplicate::check(&ctx, changes)?;
    out.extend(deadcode::check(&ctx, changes)?);
    Ok(out)
}

#[cfg(all(test, feature = "ruby"))]
mod tests {
    use crate::config::{CONFIG_FILE, Config};
    use crate::engine::Engine;
    use crate::finding::Finding;
    use crate::git::testutil::{git, repo};
    use crate::rule::Stage;
    use std::path::Path;

    fn write(d: &Path, rel: &str, text: &str) {
        let p = d.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    fn commit(d: &Path) {
        git(d, &["add", "."]);
        git(d, &["commit", "-qm", "c"]);
    }

    /// Vi phạm chất lượng của working tree so với HEAD: (id, file:dòng).
    fn quality(d: &Path) -> Vec<(String, String)> {
        let e = Engine::load(d).unwrap();
        e.check_changed(Stage::Session)
            .unwrap()
            .into_iter()
            .filter(|f| f.rule_id.starts_with("quality."))
            .map(|f: Finding| (f.rule_id, format!("{}:{}", f.file, f.line)))
            .collect()
    }

    /// Hàm Ruby có `n` nhánh `if` nối tiếp (cc = n + 1).
    fn branchy(name: &str, n: usize) -> String {
        let mut s = format!("  def {name}(x)\n");
        for i in 0..n {
            s += &format!("    return {i} if x == {i}\n");
        }
        s + "    nil\n  end\n"
    }

    #[test]
    fn phuc_tap_chi_bao_ham_moi_va_ham_bi_lam_te_hon() {
        let d = repo();
        let legacy = format!("class A\n{}end\n", branchy("old", 20));
        write(d.path(), "app/a.rb", &legacy);
        write(
            d.path(),
            "app/use.rb",
            "A.new.old(1)\nA.new.fresh(1)\nA.new.small(1)\n",
        );
        commit(d.path());
        // Sửa cạnh hàm cũ đã vượt ngưỡng mà không làm tệ hơn: không báo.
        write(d.path(), "app/a.rb", &format!("# 説明\n{legacy}"));
        assert!(quality(d.path()).is_empty());
        // Làm hàm cũ phức tạp hơn: báo kèm số đo cũ / mới.
        write(
            d.path(),
            "app/a.rb",
            &format!("class A\n{}end\n", branchy("old", 21)),
        );
        let e = Engine::load(d.path()).unwrap();
        let f = e.check_changed(Stage::Session).unwrap();
        let cc: Vec<&Finding> = f
            .iter()
            .filter(|f| f.rule_id == "quality.complexity.cyclomatic")
            .collect();
        assert_eq!(cc.len(), 1, "{f:?}");
        assert!(cc[0].message.contains("21 -> 22"), "{}", cc[0].message);
        assert_eq!(cc[0].line, 2);
        // Hàm mới vượt ngưỡng: báo; hàm mới nhỏ: không.
        write(
            d.path(),
            "app/a.rb",
            &format!(
                "class A\n{}{}{}end\n",
                branchy("old", 20),
                branchy("fresh", 16),
                branchy("small", 3)
            ),
        );
        assert_eq!(
            quality(d.path()),
            vec![(
                "quality.complexity.cyclomatic".to_string(),
                "app/a.rb:25".to_string()
            )]
        );
    }

    #[test]
    fn phuc_tap_theo_nguong_workspace_va_allow() {
        let d = repo();
        write(
            d.path(),
            CONFIG_FILE,
            "complexity: {max_params: 2}\nworkspaces:\n  - path: legacy\n    complexity: {max_params: 5}\n",
        );
        commit(d.path());
        let src = "def f(a, b, c)\n  [a, b, c]\nend\nf(1, 2, 3)\n";
        write(d.path(), "app/x.rb", src);
        write(d.path(), "legacy/x.rb", src);
        assert_eq!(
            quality(d.path()),
            vec![(
                "quality.complexity.params".to_string(),
                "app/x.rb:1".to_string()
            )]
        );
        let cfg = Config::load(d.path()).unwrap();
        assert_eq!(cfg.complexity_for("legacy/a/b.rb").max_params, 5);
        assert_eq!(cfg.complexity_for("legacy/a/b.rb").max_cc, 15);
        assert_eq!(cfg.complexity_for("legacy2/b.rb").max_params, 2);
        // aiguard-allow có lý do ở dòng trên bỏ được cảnh báo.
        write(
            d.path(),
            "app/x.rb",
            &format!("# aiguard-allow quality.complexity.* -- API ngoài cố định chữ ký\n{src}"),
        );
        assert!(quality(d.path()).is_empty());
    }

    /// Đoạn logic đủ dài (11 dòng) để làm khối trùng.
    fn logic(var: &str, call: &str) -> String {
        format!(
            "  def run_{var}(items)\n    {var} = []\n    items.each do |it|\n      next if it.nil?\n      if it.size > 3\n        {var} << {call}(it, 1)\n      else\n        {var} << {call}(it, 2)\n      end\n    end\n    {var}.compact.uniq\n  end\n"
        )
    }

    #[test]
    fn trung_lap_kieu_2_va_khong_bao_no_cu() {
        let d = repo();
        write(
            d.path(),
            "app/a.rb",
            &format!("class A\n{}end\n", logic("acc", "wrap")),
        );
        // Nợ cũ: đã trùng từ trước, không đổi thì không báo.
        write(
            d.path(),
            "app/old.rb",
            &format!("class Old\n{}end\n", logic("acc", "wrap")),
        );
        write(
            d.path(),
            "app/use.rb",
            "A.new.run_acc([])\nOld.new.run_acc([])\nB.new.run_res([])\n",
        );
        commit(d.path());
        assert!(quality(d.path()).is_empty());
        // Chép lại đoạn cũ, đổi tên biến / hàm gọi: vẫn là trùng (kiểu 2).
        write(
            d.path(),
            "app/b.rb",
            &format!("class B\n{}end\n", logic("res", "pack")),
        );
        let got = quality(d.path());
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, "quality.duplicate");
        // Dòng `class B` cũng thuộc khối trùng (`class A` cùng dạng token).
        assert_eq!(got[0].1, "app/b.rb:1");
        // Test và migration không xét.
        write(d.path(), "app/b.rb", "class B\nend\n");
        write(
            d.path(),
            "spec/b_spec.rb",
            &format!("class S\n{}end\n", logic("res", "pack")),
        );
        write(
            d.path(),
            "db/migrate/1_x.rb",
            &format!("class M\n{}end\n", logic("res", "pack")),
        );
        assert!(
            quality(d.path())
                .iter()
                .all(|(id, _)| id != "quality.duplicate")
        );
    }

    #[test]
    fn pre_commit_xet_noi_dung_trong_index() {
        let d = repo();
        write(
            d.path(),
            "app/a.rb",
            &format!("class A\n{}end\n", logic("acc", "wrap")),
        );
        write(
            d.path(),
            "app/use.rb",
            "A.new.run_acc([])\nB.new.run_res([])\n",
        );
        commit(d.path());
        write(
            d.path(),
            "app/b.rb",
            &format!("class B\n{}end\n", logic("res", "pack")),
        );
        git(d.path(), &["add", "app/b.rb"]);
        // Bản trên đĩa đã khác, nhưng commit lấy bản trong index.
        write(d.path(), "app/b.rb", "class B\nend\n");
        let e = Engine::load(d.path()).unwrap();
        let ids: Vec<String> = e
            .check_staged()
            .unwrap()
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert!(ids.contains(&"quality.duplicate".to_string()), "{ids:?}");
    }

    #[test]
    fn code_chet_chi_bao_symbol_moi_khong_ai_dung() {
        let d = repo();
        write(
            d.path(),
            "app/models/a.rb",
            "class A\n  def used\n  end\nend\n",
        );
        write(d.path(), "app/use.rb", "A.new.used\n");
        commit(d.path());
        write(
            d.path(),
            "app/models/a.rb",
            "class A\n  before_save :by_symbol\n\n  def used\n  end\n\n  def by_symbol\n  end\n\n  def by_view\n  end\n\n  def unused\n    unused_helper\n  end\n\n  def only_test\n  end\n\n  def dynamic_x\n  end\n\n  def call\n  end\nend\n",
        );
        write(d.path(), "app/views/a/show.html.erb", "<%= @a.by_view %>\n");
        write(d.path(), "app/disp.rb", "A.new.send(\"dynamic_#{k}\")\n");
        write(d.path(), "spec/a_spec.rb", "it { A.new.only_test }\n");
        // File điểm vào (controller): action không ai gọi trong code vẫn không báo.
        write(
            d.path(),
            "app/controllers/x_controller.rb",
            "class XController\n  def index\n  end\nend\n",
        );
        let got = quality(d.path());
        assert_eq!(
            got,
            vec![
                (
                    "quality.deadcode".to_string(),
                    "app/models/a.rb:13".to_string()
                ),
                (
                    "quality.deadcode".to_string(),
                    "app/models/a.rb:17".to_string()
                ),
            ],
        );
        let e = Engine::load(d.path()).unwrap();
        let f = e.check_changed(Stage::Session).unwrap();
        let msg = &f.iter().find(|f| f.line == 17).unwrap().message;
        assert!(msg.contains("chỉ được dùng trong test"), "{msg}");
    }

    #[test]
    fn code_chet_class_moi_chi_bao_mot_lan_va_override_thu_vien() {
        let d = repo();
        write(d.path(), "app/base.rb", "class Base\nend\n");
        commit(d.path());
        // Class mới không ai dùng: chỉ báo class, không báo từng method trong nó.
        write(
            d.path(),
            "app/lonely.rb",
            "class Lonely\n  def a\n  end\n\n  def b\n  end\nend\n",
        );
        // Method trong class con của lớp thư viện (không định nghĩa trong repo): có thể là
        // override được thư viện gọi, không báo. Lớp cha trong repo thì vẫn xét.
        write(
            d.path(),
            "app/adapter.rb",
            "class Adapter < Gem::CookieAdapter\n  def set_cookie\n  end\nend\nclass Child < Base\n  def nobody\n  end\nend\nAdapter.new\nChild.new\n",
        );
        assert_eq!(
            quality(d.path()),
            vec![
                (
                    "quality.deadcode".to_string(),
                    "app/adapter.rb:6".to_string()
                ),
                (
                    "quality.deadcode".to_string(),
                    "app/lonely.rb:1".to_string()
                ),
            ]
        );
    }

    #[cfg(feature = "rust")]
    #[test]
    fn khoi_test_trong_file_rust() {
        let src = "fn a() {}\n\n#[cfg(all(\n    test,\n    feature = \"x\"\n))]\nmod tests {\n    fn helper() {}\n}\n";
        assert_eq!(super::inline_tests("src/a.rs", src).unwrap(), vec![(3, 9)]);
        assert!(super::inline_tests("src/a.rb", src).unwrap().is_empty());
    }

    #[cfg(feature = "javascript")]
    #[test]
    fn code_chet_vue_tinh_ca_template() {
        let d = repo();
        write(
            d.path(),
            "src/main.js",
            "import Foo from './components/Foo.vue'\n",
        );
        commit(d.path());
        write(
            d.path(),
            "src/components/Foo.vue",
            "<template>\n  <button @click=\"save\">x</button>\n</template>\n<script>\nexport default {\n  methods: {\n    save() {},\n    unused() {},\n  },\n}\n</script>\n",
        );
        assert_eq!(
            quality(d.path()),
            vec![(
                "quality.deadcode".to_string(),
                "src/components/Foo.vue:8".to_string()
            )]
        );
    }
}
