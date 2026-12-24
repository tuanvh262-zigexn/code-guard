//! Kiểm tra CLI từ đầu đến cuối trên repo git thật: pre-commit, baseline, đổi tên file.

use std::path::Path;
use std::process::{Command, Output};

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn aiguard(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aiguard"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn repo() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    git(d.path(), &["init", "-q"]);
    git(d.path(), &["config", "user.email", "t@t"]);
    git(d.path(), &["config", "user.name", "t"]);
    std::fs::write(
        d.path().join(".aiguard.yml"),
        "version: 1\nlanguages: [ruby]\n",
    )
    .unwrap();
    d
}

fn write(d: &Path, rel: &str, body: &str) {
    let p = d.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

#[test]
fn pre_commit_chan_vi_pham_moi_ke_ca_repo_chua_co_commit() {
    let d = repo();
    write(d.path(), "app/a.rb", "binding.pry\n");
    git(d.path(), &["add", "."]);
    let o = aiguard(d.path(), &["check", "--staged"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains("ruby.debugger"));
    write(d.path(), "app/a.rb", "x = 1\n");
    git(d.path(), &["add", "."]);
    let o = aiguard(d.path(), &["check", "--staged"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
}

#[test]
fn doi_ten_file_khong_bien_no_cu_thanh_moi() {
    let d = repo();
    write(d.path(), "app/old.rb", "x = g rescue nil\n");
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "i"]);
    git(d.path(), &["mv", "app/old.rb", "app/new.rb"]);
    let o = aiguard(d.path(), &["check", "--staged"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let o = aiguard(d.path(), &["check"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
}

#[test]
fn commit_file_bi_mat_va_xoa_test_bi_chan() {
    let d = repo();
    write(
        d.path(),
        "spec/a_spec.rb",
        "it 'a' do\n  expect(1).to eq 1\nend\n",
    );
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "i"]);
    write(d.path(), ".env", "TOKEN=1\n");
    write(d.path(), ".env.example", "TOKEN=\n");
    git(d.path(), &["add", "-f", ".env", ".env.example"]);
    git(d.path(), &["rm", "-q", "spec/a_spec.rb"]);
    let o = aiguard(d.path(), &["check", "--staged", "--json"]);
    let out = text(&o);
    assert_eq!(o.status.code(), Some(1), "{out}");
    assert!(
        out.contains("universal.file.sensitive") && out.contains("\".env\""),
        "{out}"
    );
    assert!(!out.contains(".env.example"), "{out}");
    // Xoá test chỉ cảnh báo khi commit (người dùng có thể chủ ý xoá).
    assert!(out.contains("universal.test.removed"), "{out}");
}

#[test]
fn baseline_khong_khoa_bi_mat() {
    let d = repo();
    // Ghép chuỗi để chính file test không chứa key mẫu.
    let key = format!("AKIA{}", "Z2Z3Z4Z5Z6Z7Z2Z3");
    write(
        d.path(),
        "app/a.rb",
        &format!("x = g rescue nil\nk = \"{key}\"\n"),
    );
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "i"]);
    let o = aiguard(d.path(), &["baseline"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(
        text(&o).contains("1 bí mật KHÔNG được khoá"),
        "{}",
        text(&o)
    );
    let o = aiguard(d.path(), &["check", "--all"]);
    let out = text(&o);
    assert_eq!(o.status.code(), Some(1), "{out}");
    assert!(
        out.contains("aws-access-key") && !out.contains("rescue-nil"),
        "{out}"
    );
}

#[test]
fn cau_hinh_hong_bao_loi_ro_rang() {
    let d = repo();
    write(d.path(), ".aiguard.yml", "version: 1\nlanguages: [cobol]\n");
    let o = aiguard(d.path(), &["check"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o).contains("cobol"), "{}", text(&o));
    write(d.path(), ".aiguard.yml", "version: 1\nrules_dir: ../x\n");
    let o = aiguard(d.path(), &["rules"]);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn hook_pre_tool_use_loi_thi_chan() {
    let d = repo();
    let mut child = Command::new(env!("CARGO_BIN_EXE_aiguard"))
        .args(["hook", "pre-tool-use"])
        .current_dir(d.path())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(b"not json").unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn review_theo_nhanh_nhu_diff_cua_pr() {
    let d = repo();
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "init"]);
    git(d.path(), &["branch", "-M", "main"]);
    git(d.path(), &["checkout", "-qb", "feature"]);
    write(d.path(), "config/routes.rb", "get '/x', to: 'x#show'\n");
    write(
        d.path(),
        "app/models/u.rb",
        "def n\n  name || 'guest'\nend\n",
    );
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "feature"]);
    let o = aiguard(d.path(), &["review", "--base", "main"]);
    let t = text(&o);
    assert!(o.status.success(), "{t}");
    assert!(t.contains("config/routes.rb"), "{t}");
    assert!(t.contains("IDOR"), "{t}");
    assert!(t.contains("app/models/u.rb"), "{t}");
    // Không có thay đổi so với chính nó.
    let t = text(&aiguard(d.path(), &["review", "--base", "HEAD"]));
    assert!(
        t.contains("0 file đổi") && !t.contains("CHƯA commit"),
        "{t}"
    );
    // Thay đổi chưa commit không nằm trong review theo `base`: phải nói rõ.
    write(d.path(), "app/models/u.rb", "def n\n  name\nend\n");
    let t = text(&aiguard(d.path(), &["review", "--base", "main"]));
    assert!(t.contains("1 file có thay đổi CHƯA commit"), "{t}");
}

#[test]
fn linter_that_chi_giu_loi_o_dong_moi_va_bao_loi_khi_hong() {
    let d = repo();
    write(
        d.path(),
        ".aiguard.yml",
        "version: 1\nlanguages: [ruby]\nlinters:\n  - name: fake\n    run: [sh, lint.sh]\n    files: ['**/*.rb']\n",
    );
    // Linter giả: báo mọi dòng của mọi file được truyền vào, thoát 1 như ccru / rubocop.
    write(
        d.path(),
        "lint.sh",
        "for f in \"$@\"; do awk -v f=\"$f\" '{print f\":\"NR\":1: C: Fake/Cop: dong \"NR}' \"$f\"; done\nexit 1\n",
    );
    write(d.path(), "app/a.rb", "x = 1\ny = 2\n");
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "init"]);
    write(d.path(), "app/a.rb", "x = 1\ny = 2\nz = 3\n");
    write(d.path(), "app/b.rb", "w = 4\n");
    let o = aiguard(d.path(), &["check"]);
    let t = text(&o);
    assert!(!o.status.success(), "{t}");
    assert!(t.contains("app/a.rb:3"), "{t}");
    assert!(t.contains("app/b.rb:1"), "{t}");
    assert!(!t.contains("app/a.rb:1"), "{t}");
    assert!(!t.contains("app/a.rb:2"), "{t}");
    assert!(t.contains("Fake/Cop"), "{t}");
    // Pre-commit: chỉ dòng đã stage.
    git(d.path(), &["add", "app/b.rb"]);
    let t = text(&aiguard(d.path(), &["check", "--staged"]));
    assert!(t.contains("app/b.rb:1") && !t.contains("app/a.rb:3"), "{t}");

    // Linter hỏng (thoát lỗi, không in dòng file:dòng) là lỗi, không phải "sạch".
    write(
        d.path(),
        ".aiguard.yml",
        "version: 1\nlanguages: [ruby]\nlinters:\n  - name: hong\n    run: [sh, -c, 'echo bundler: command not found; exit 127']\n    files: ['**/*.rb']\n    append_files: false\n",
    );
    let o = aiguard(d.path(), &["check"]);
    let t = text(&o);
    assert!(!o.status.success(), "{t}");
    assert!(t.contains("command not found"), "{t}");
    assert!(t.contains("linter.hong"), "{t}");

    // Tắt được bằng severity như luật thường.
    write(
        d.path(),
        ".aiguard.yml",
        "version: 1\nlanguages: [ruby]\nseverity: {linter.hong: off}\nlinters:\n  - name: hong\n    run: [sh, -c, 'exit 127']\n    files: ['**/*.rb']\n    append_files: false\n",
    );
    let t = text(&aiguard(d.path(), &["check"]));
    assert!(!t.contains("linter.hong"), "{t}");

    // Quá thời gian thì dừng và báo lỗi.
    write(
        d.path(),
        ".aiguard.yml",
        "version: 1\nlanguages: [ruby]\nlinters:\n  - name: cham\n    run: [sleep, '5']\n    files: ['**/*.rb']\n    append_files: false\n    timeout_secs: 1\n",
    );
    let t = text(&aiguard(d.path(), &["check"]));
    assert!(t.contains("quá 1s"), "{t}");
}

#[test]
fn linter_in_duong_dan_tuyet_doi_va_cache_va_stage_mot_phan() {
    let d = repo();
    // Linter giả in đường dẫn tuyệt đối (như rubocop --format emacs), đếm số lần chạy, và in thêm
    // một dòng backtrace của gem (không thuộc file nào đang lint).
    write(
        d.path(),
        ".aiguard.yml",
        "version: 1\nlanguages: [ruby]\nlinters:\n  - name: abs\n    run: [sh, lint.sh]\n    files: ['**/*.rb']\n",
    );
    write(
        d.path(),
        "lint.sh",
        "echo run >> .runs\necho '/usr/lib/gems/x.rb:12: warning: deprecated'\nfor f in \"$@\"; do awk -v f=\"$PWD/$f\" '/BAD/{print f\":\"NR\":1: W: Fake: bad\"}' \"$f\"; done\nexit 1\n",
    );
    write(d.path(), ".gitignore", ".runs\n");
    write(d.path(), "app/a.rb", "x = 1\ny = 2\n");
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "init"]);
    write(d.path(), "app/a.rb", "x = 1\nBAD\ny = 2\n");
    // Tên file bắt đầu bằng `-` không thành option của linter.
    write(d.path(), "-c.rb", "BAD\n");
    let o = aiguard(d.path(), &["check"]);
    let t = text(&o);
    assert!(!o.status.success(), "{t}");
    assert!(t.contains("app/a.rb:2"), "{t}");
    assert!(t.contains("-c.rb:1"), "{t}");
    let runs = |d: &Path| {
        std::fs::read_to_string(d.join(".runs"))
            .unwrap()
            .lines()
            .count()
    };
    assert_eq!(runs(d.path()), 1);
    // Không có gì đổi: dùng kết quả cũ, không chạy lại linter.
    let t = text(&aiguard(d.path(), &["check"]));
    assert!(t.contains("app/a.rb:2"), "{t}");
    assert_eq!(runs(d.path()), 1);
    std::fs::remove_file(d.path().join("-c.rb")).unwrap();

    // Linter thoát lỗi, chỉ in dòng không thuộc file đang lint: là lỗi, không phải sạch.
    write(d.path(), "app/a.rb", "x = 1\ny = 2\nz = 3\n");
    let o = aiguard(d.path(), &["check"]);
    let t = text(&o);
    assert!(!o.status.success(), "{t}");
    assert!(t.contains("linter.abs"), "{t}");

    // Pre-commit khi file còn thay đổi chưa stage: số dòng theo bản trên đĩa mà linter đọc.
    write(d.path(), "app/a.rb", "x = 1\ny = 2\nBAD\n");
    git(d.path(), &["add", "app/a.rb"]);
    write(d.path(), "app/a.rb", "top = 0\nx = 1\ny = 2\nBAD\n");
    let o = aiguard(d.path(), &["check", "--staged"]);
    let t = text(&o);
    assert!(!o.status.success(), "{t}");
    assert!(t.contains("app/a.rb:4") && t.contains("chưa stage"), "{t}");
}

#[test]
fn linter_khong_doc_duoc_diff_theo_cau_hinh_git_nguoi_dung() {
    let d = repo();
    write(
        d.path(),
        ".aiguard.yml",
        "version: 1\nlanguages: [ruby]\nlinters:\n  - name: fake\n    run: [sh, lint.sh]\n    files: ['**/*.rb']\n",
    );
    write(
        d.path(),
        "lint.sh",
        "for f in \"$@\"; do awk -v f=\"$f\" '/BAD/{print f\":\"NR\":1: W: Fake: bad\"}' \"$f\"; done\nexit 1\n",
    );
    write(d.path(), "app/a.rb", "x = 1\n");
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "init"]);
    git(d.path(), &["config", "diff.noprefix", "true"]);
    git(d.path(), &["config", "diff.mnemonicPrefix", "true"]);
    write(d.path(), "app/a.rb", "x = 1\nBAD\n");
    let t = text(&aiguard(d.path(), &["check"]));
    assert!(t.contains("app/a.rb:2"), "{t}");
}

#[test]
fn check_base_bat_ca_phan_da_commit_nhu_ci() {
    let d = repo();
    write(
        d.path(),
        ".aiguard.yml",
        "version: 1\nlanguages: [ruby]\nlinters:\n  - name: fake\n    run: [sh, lint.sh]\n    files: ['**/*.rb']\n",
    );
    write(
        d.path(),
        "lint.sh",
        "for f in \"$@\"; do awk -v f=\"$f\" '/BAD/{print f\":\"NR\":1: W: Fake: bad\"}' \"$f\"; done\nexit 1\n",
    );
    write(d.path(), "app/a.rb", "BAD\nx = 1\n");
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "init"]);
    git(d.path(), &["branch", "-M", "main"]);
    git(d.path(), &["checkout", "-qb", "feature"]);
    write(d.path(), "app/a.rb", "BAD\nx = 1\nBAD\n");
    write(d.path(), "app/b.rb", "y = foo rescue nil\n");
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "feature"]);
    // Đã commit hết: `check` thường không thấy gì.
    assert!(aiguard(d.path(), &["check"]).status.success());
    let o = aiguard(d.path(), &["check", "--base", "main"]);
    let t = text(&o);
    assert!(!o.status.success(), "{t}");
    assert!(t.contains("app/a.rb:3") && !t.contains("app/a.rb:1"), "{t}");
    assert!(t.contains("ruby.rescue-nil"), "{t}");
}

#[test]
fn linter_cwd_files_giua_lenh_va_file_doi_ten() {
    let d = repo();
    // Linter chạy trong thư mục con `web`, danh sách file đặt giữa lệnh bằng `{files}`; linter
    // kiểm tham số cuối là `--end` để chắc file không bị nối vào cuối.
    write(
        d.path(),
        ".aiguard.yml",
        "version: 1\nlanguages: [ruby]\nlinters:\n  - name: sub\n    run: [sh, lint.sh, '{files}', --end]\n    files: ['**/*.rb']\n    cwd: web\n",
    );
    write(
        d.path(),
        "web/lint.sh",
        "last=''; for a in \"$@\"; do last=$a; done\n[ \"$last\" = --end ] || { echo \"bad args: $*\"; exit 2; }\nfor f in \"$@\"; do [ \"$f\" = --end ] || awk -v f=\"$f\" '/BAD/{print f\":\"NR\":1: W: Fake: bad\"}' \"$f\"; done\nexit 1\n",
    );
    write(d.path(), "web/app/old.rb", "BAD\nx = 1\n");
    write(d.path(), "other/b.rb", "BAD\n");
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "init"]);
    // Đổi tên (đã `git mv`) và thêm một dòng lỗi: dòng lỗi cũ đi theo file không bị báo.
    git(d.path(), &["mv", "web/app/old.rb", "web/app/new.rb"]);
    write(d.path(), "web/app/new.rb", "BAD\nx = 1\nBAD\n");
    // File ngoài `cwd` không được đưa cho linter.
    write(d.path(), "other/b.rb", "BAD\nBAD\n");
    let o = aiguard(d.path(), &["check"]);
    let t = text(&o);
    assert!(!o.status.success(), "{t}");
    assert!(t.contains("web/app/new.rb:3"), "{t}");
    assert!(!t.contains("web/app/new.rb:1"), "{t}");
    assert!(!t.contains("other/b.rb") && !t.contains("bad args"), "{t}");
}

/// `setup` trên máy mới: đăng ký MCP qua `claude` (giả), thêm hook vào ~/.claude/settings.json
/// (giữ cấu hình đang có), chạy lại không đổi gì, `--uninstall` gỡ sạch phần của aiguard.
#[cfg(unix)]
#[test]
fn setup_cam_mcp_va_hook_muc_user_va_go_duoc() {
    let home = tempfile::tempdir().unwrap();
    let bin = tempfile::tempdir().unwrap();
    // `claude` giả: ghi lại lệnh; `mcp get` trả theo file trạng thái.
    write(
        bin.path(),
        "claude",
        "#!/bin/sh\necho \"$*\" >> \"$HOME/claude.log\"\ncase \"$1 $2\" in\n  'mcp get') [ -f \"$HOME/mcp\" ] && { cat \"$HOME/mcp\"; exit 0; }; exit 1;;\n  'mcp add') echo \"$*\" > \"$HOME/mcp\";;\n  'mcp remove') rm -f \"$HOME/mcp\";;\nesac\n",
    );
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            bin.path().join("claude"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    write(
        home.path(),
        ".claude/settings.json",
        r#"{"model": "x", "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "other"}]}]}}"#,
    );
    let path = format!(
        "{}:{}",
        bin.path().display(),
        std::env::var("PATH").unwrap()
    );
    let run = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_aiguard"))
            .args(args)
            .current_dir(home.path())
            .env("HOME", home.path())
            .env("PATH", &path)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", text(&o));
        text(&o)
    };
    let settings = || -> serde_json::Value {
        serde_json::from_str(
            &std::fs::read_to_string(home.path().join(".claude/settings.json")).unwrap(),
        )
        .unwrap()
    };
    let exe = std::path::Path::new(env!("CARGO_BIN_EXE_aiguard"))
        .canonicalize()
        .unwrap();
    let exe = exe.to_str().unwrap();

    let t = run(&["setup"]);
    assert!(t.contains("đăng ký MCP"), "{t}");
    let mcp = std::fs::read_to_string(home.path().join("mcp")).unwrap();
    assert!(
        mcp.contains("--scope user aiguard --") && mcp.contains(exe),
        "{mcp}"
    );
    let s = settings();
    assert_eq!(s["model"], "x");
    assert_eq!(s["hooks"]["Stop"].as_array().unwrap().len(), 2);
    assert_eq!(
        s["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
        format!("{exe} hook pre-tool-use")
    );
    assert!(
        home.path()
            .join(".claude/settings.json.aiguard-bak")
            .exists()
    );

    // Chạy lại: không đăng ký lại, không ghi lại settings.
    let t = run(&["setup"]);
    assert!(t.contains("giữ nguyên"), "{t}");
    let log = std::fs::read_to_string(home.path().join("claude.log")).unwrap();
    assert_eq!(log.matches("mcp add").count(), 1, "{log}");

    let t = run(&["setup", "--uninstall"]);
    assert!(t.contains("bỏ MCP") && t.contains("bỏ hook"), "{t}");
    assert!(!home.path().join("mcp").exists());
    let s = settings();
    assert_eq!(s["hooks"]["Stop"].as_array().unwrap().len(), 1);
    assert!(s["hooks"]["PreToolUse"].as_array().unwrap().is_empty());
}

/// `setup --refresh` (chạy sau `update`): không thêm gì khi người dùng chưa cài, làm mới khi đã cài.
#[cfg(unix)]
#[test]
fn setup_refresh_chi_lam_moi_phan_da_cai() {
    let home = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_aiguard"))
            .args(args)
            .current_dir(home.path())
            .env("HOME", home.path())
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", text(&o));
    };
    write(home.path(), ".claude/settings.json", r#"{"model": "x"}"#);
    run(&["setup", "--refresh"]);
    let s = std::fs::read_to_string(home.path().join(".claude/settings.json")).unwrap();
    assert!(!s.contains("aiguard"), "{s}");
    // Đã có hook bản cũ (thiếu SessionStart, matcher thiếu Read): làm mới.
    write(
        home.path(),
        ".claude/settings.json",
        r#"{"hooks": {"PreToolUse": [{"matcher": "Bash|Write", "hooks": [{"type": "command", "command": "aiguard hook pre-tool-use"}]}]}}"#,
    );
    run(&["setup", "--refresh"]);
    let s: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(home.path().join(".claude/settings.json")).unwrap(),
    )
    .unwrap();
    assert!(
        s["hooks"]["SessionStart"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .ends_with("hook session-start")
    );
    assert_eq!(
        s["hooks"]["PreToolUse"][0]["matcher"],
        "Bash|Monitor|Read|Grep|Write|Edit|MultiEdit|NotebookEdit|mcp__aiguard__.*"
    );
    assert_eq!(s["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
}

#[cfg(feature = "ruby")]
#[test]
fn refs_tim_cho_dung_theo_ast_tu_thu_muc_con() {
    let d = repo();
    write(
        d.path(),
        "app/models/user.rb",
        "class User\n  def full_name\n  end\nend\n",
    );
    write(
        d.path(),
        "app/views/show.rb",
        "# full_name\nuser.full_name\nputs 'full_name'\n",
    );
    let o = aiguard(&d.path().join("app/views"), &["refs", "full_name"]);
    assert!(o.status.success(), "{}", text(&o));
    let out = text(&o);
    assert!(
        out.contains("app/models/user.rb:2: [def] def full_name")
            && out.contains("app/views/show.rb:2: user.full_name")
            && !out.contains("show.rb:1")
            && !out.contains("show.rb:3"),
        "{out}"
    );
    // `--path` tính từ thư mục hiện tại.
    let o = aiguard(
        &d.path().join("app/views"),
        &["refs", "full_name", "--path", "."],
    );
    let out = text(&o);
    assert!(
        out.contains("show.rb:2") && !out.contains("user.rb"),
        "{out}"
    );
    let o = aiguard(d.path(), &["refs", "full_name", "--limit", "0"]);
    assert!(!o.status.success());
}

#[cfg(feature = "javascript")]
#[test]
fn reuse_va_context_tu_cli() {
    let d = repo();
    write(
        d.path(),
        "src/utils/formatDate.ts",
        "/** Định dạng ngày */\nexport function formatDate(d: Date) {}\n",
    );
    write(
        d.path(),
        "src/utils/formatMoney.ts",
        "export const formatMoney = (n: number) => n;\n",
    );
    let o = aiguard(d.path(), &["reuse", "format date"]);
    let out = text(&o);
    assert!(o.status.success(), "{out}");
    assert!(
        out.contains("- function formatDate src/utils/formatDate.ts:2")
            && out.contains("doc: Định dạng ngày"),
        "{out}"
    );
    let o = aiguard(
        &d.path().join("src"),
        &["reuse", "format", "--kind", "function", "--limit", "1"],
    );
    assert!(text(&o).contains("1 symbol khớp"), "{}", text(&o));
    let o = aiguard(&d.path().join("src/utils"), &["context", "parseDate.ts"]);
    let out = text(&o);
    assert!(
        o.status.success()
            && out.contains("# `src/utils/parseDate.ts` (file mới, vai trò util)")
            && out.contains("Quy ước: tên file camelCase (2/2)"),
        "{out}"
    );
    assert!(
        !aiguard(d.path(), &["reuse", "x", "--limit", "0"])
            .status
            .success()
    );
}

#[test]
fn yaml_hong_cu_phap_bi_bao_template_thi_bo_qua() {
    let d = repo();
    write(d.path(), "config/a.yml", "a: 1\n");
    write(d.path(), "config/old.yml", "a: [1\n");
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-qm", "init"]);
    write(d.path(), "config/a.yml", "a: 1\nb: [1, 2\n");
    write(d.path(), "config/db.yml", "url: <%= ENV['X'] %>\nb: [1\n");
    // Hỏng sẵn từ trước: không tính cho lần sửa này.
    write(d.path(), "config/old.yml", "a: [1\nb: 2\n");
    let o = aiguard(d.path(), &["check"]);
    let t = text(&o);
    assert!(!o.status.success(), "{t}");
    assert!(
        t.contains("config/a.yml") && t.contains("quality.yaml.syntax"),
        "{t}"
    );
    assert!(
        !t.contains("config/db.yml") && !t.contains("config/old.yml"),
        "{t}"
    );
}
