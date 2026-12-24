//! Phần kiểm thêm của bash guard: lệnh chạy ở máy khác / trong container / trong file script /
//! trong chuỗi code của trình thông dịch, đọc nội dung file bí mật, lệnh docker / Redis / SQL xoá
//! dữ liệu.

use super::*;

/// Lỗi do đường dẫn ở máy khác / container (máy này không giải được): hỏi thay vì chặn hẳn.
const SOFT_REMOTE: &[&str] = &[
    "shell.unknown-target",
    "fs.rm-recursive-dynamic",
    "fs.rm-recursive-outside",
    "guard.protected-path",
    "secret.write-sensitive",
    "secret.read",
    "fs.rm-git",
];

/// Lệnh đọc nội dung file (in ra màn hình / đưa vào ngữ cảnh của AI).
const READERS: &[&str] = &[
    "cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg", "ag", "xxd", "od",
    "hexdump", "base64", "strings", "awk", "gawk", "sed", "cut", "sort", "uniq", "nl", "tac",
    "bat", "batcat", "jq", "yq", "diff", "cmp", "view", "column", "fold", "paste", "rev",
];

/// Lệnh mà đối số không phải cờ đầu tiên là pattern / chương trình, không phải file.
const PATTERN_FIRST: &[&str] = &[
    "grep", "egrep", "fgrep", "rg", "ag", "awk", "gawk", "sed", "jq", "yq",
];

/// Gắn nhãn chỗ chạy vào lý do; ở máy khác / container thì lỗi do đường dẫn thành câu hỏi.
fn relabel(v: Verdict, label: &str, soften: bool) -> Option<Verdict> {
    let reason = format!("({label}) {}", v.reason);
    if !v.ask && soften && SOFT_REMOTE.contains(&v.id.as_str()) {
        return ask(&v.id, reason);
    }
    Some(Verdict { reason, ..v })
}

/// Trạng thái cho lệnh chạy ở máy khác / container: không biết thư mục hiện tại, không có biến.
fn foreign_state() -> State {
    State {
        cwd: None,
        vars: HashMap::new(),
        loops: Vec::new(),
        links: Vec::new(),
    }
}

/// `ssh [cờ] host lệnh...`: (host, lệnh chạy ở máy kia). Không có lệnh thì `None`.
fn ssh_remote(args: &[String]) -> Option<(String, Option<String>)> {
    const VALUE_FLAGS: &str = "BbcDEeFIiJLlmOoPpQRSWw";
    let mut i = 0;
    while let Some(a) = args.get(i) {
        if a == "--" {
            i += 1;
            break;
        }
        if !a.starts_with('-') || a.len() < 2 {
            break;
        }
        let flags = &a[1..];
        // `-p 22` (giá trị ở từ sau) khác `-p22` (giá trị dính liền).
        if let Some(pos) = flags.find(|c| VALUE_FLAGS.contains(c))
            && pos + 1 == flags.len()
        {
            i += 1;
        }
        i += 1;
    }
    let host = args.get(i)?.clone();
    let rest = &args[i + 1..];
    Some((host, (!rest.is_empty()).then(|| rest.join(" "))))
}

/// Cờ của docker / podman / compose có nhận giá trị ở từ kế tiếp.
const DOCKER_VALUE_FLAGS: &[&str] = &[
    "-e",
    "--env",
    "--env-file",
    "-u",
    "--user",
    "-w",
    "--workdir",
    "--detach-keys",
    "--index",
    "-v",
    "--volume",
    "-p",
    "--publish",
    "--name",
    "--network",
    "--net",
    "--entrypoint",
    "--mount",
    "-l",
    "--label",
    "--platform",
    "--cpus",
    "-m",
    "--memory",
    "--add-host",
    "--hostname",
    "-h",
    "--restart",
    "--pull",
    "--log-driver",
    "--log-opt",
    "--device",
    "--cap-add",
    "--cap-drop",
    "--security-opt",
    "--ulimit",
    "--tmpfs",
    "--gpus",
    "--shm-size",
    "--dns",
    "--ipc",
    "--pid",
    "--runtime",
    "--stop-signal",
    "--volumes-from",
    "--link",
    "--expose",
    "--cidfile",
    "--memory-swap",
    "--cpu-shares",
    "--cpuset-cpus",
    "--health-cmd",
    "--group-add",
    "--userns",
    "--uts",
    "--label-file",
    "--attach",
    "-a",
    "--service-ports",
    "-c",
    "--context",
    "-H",
    "--host",
    "--config",
    "--log-level",
    "-f",
    "--file",
    "--project-name",
    "--profile",
    "--project-directory",
    "--ansi",
    "--progress",
    "--parallel",
    "-n",
    "--namespace",
    "--container",
    "--kubeconfig",
];

/// Bỏ cờ (kèm giá trị) ở đầu, trả vị trí từ đầu tiên không phải cờ.
fn skip_flags(args: &[String], value_flags: &[&str]) -> usize {
    let mut i = 0;
    while let Some(a) = args.get(i) {
        if a == "--" || !a.starts_with('-') || a == "-" {
            break;
        }
        let takes_value = !a.contains('=')
            && (value_flags.contains(&a.as_str())
                // `-it` / `-itu root`: cụm cờ ngắn, cờ cuối nhận giá trị.
                || (!a.starts_with("--")
                    && a.len() > 2
                    && value_flags.contains(&format!("-{}", &a[a.len() - 1..]).as_str())));
        i += if takes_value { 2 } else { 1 };
    }
    i
}

/// Lệnh chạy trong container / pod: (nhãn, lệnh bên trong).
fn container_inner(cmd: &str, args: &[String]) -> Option<(String, Vec<String>)> {
    if matches!(cmd, "kubectl" | "oc") {
        let exec = args.iter().position(|a| a == "exec")?;
        let dash = args[exec..].iter().position(|a| a == "--")? + exec;
        let target = args[exec + 1..dash]
            .iter()
            .find(|a| !a.starts_with('-'))
            .cloned()
            .unwrap_or_default();
        let inner = args[dash + 1..].to_vec();
        return (!inner.is_empty()).then(|| (format!("pod {target}"), inner));
    }
    let mut rest = &args[skip_flags(args, DOCKER_VALUE_FLAGS)..];
    if !cmd.ends_with("-compose") {
        match rest.first().map(String::as_str) {
            Some("compose") => {
                rest = &rest[1..];
                rest = &rest[skip_flags(rest, DOCKER_VALUE_FLAGS)..];
            }
            Some("container") => rest = &rest[1..],
            _ => {}
        }
    }
    let sub = rest.first()?.as_str();
    if !matches!(sub, "exec" | "run") {
        return None;
    }
    let rest = &rest[1..];
    let at = skip_flags(rest, DOCKER_VALUE_FLAGS);
    let mut at = at;
    if rest.get(at).map(String::as_str) == Some("--") {
        at += 1;
    }
    let name = rest.get(at)?.clone();
    let mut inner = rest[at + 1..].to_vec();
    if inner.first().map(String::as_str) == Some("--") {
        inner.remove(0);
    }
    (!inner.is_empty()).then(|| (format!("container {name}"), inner))
}

/// Chuỗi trong code có thể là lệnh shell được chạy (`os.system('...')`, `` `...` ``,
/// `subprocess.run(["git", "reset"])`). Không có API chạy lệnh thì rỗng.
fn shell_strings(code: &str) -> Vec<String> {
    static EXEC: OnceLock<Regex> = OnceLock::new();
    static LIST: OnceLock<Regex> = OnceLock::new();
    static LIT: OnceLock<Regex> = OnceLock::new();
    let exec = EXEC.get_or_init(|| {
        Regex::new(r"(?i)\b(system|popen|subprocess|check_output|check_call|spawn|spawnsync|exec|execsync|execfilesync|execfile|shell_exec|passthru|proc_open|open3|capture2e?|capture3|run)\b|`|%x")
            .expect("regex hằng")
    });
    if !exec.is_match(code) {
        return Vec::new();
    }
    let lit = LIT.get_or_init(|| {
        Regex::new(r#"'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"|`([^`]*)`|%x[({\[]([^)}\]]*)[)}\]]"#)
            .expect("regex hằng")
    });
    let pieces = |s: &str| -> Vec<String> {
        lit.captures_iter(s)
            .filter_map(|c| {
                (1..=4)
                    .find_map(|i| c.get(i))
                    .map(|m| m.as_str().replace("\\'", "'").replace("\\\"", "\""))
            })
            .collect()
    };
    let mut out = pieces(code);
    // Lệnh dạng danh sách: `["git", "reset", "--hard"]`, `spawnSync('git', ['reset'])`.
    let list = LIST.get_or_init(|| {
        Regex::new(r#"((?:'[^']*'|"[^"]*")\s*,\s*)?\[\s*((?:(?:'[^']*'|"[^"]*")\s*,?\s*)+)\]"#)
            .expect("regex hằng")
    });
    for c in list.captures_iter(code) {
        let head = c.get(1).map(|m| pieces(m.as_str())).unwrap_or_default();
        let body = pieces(c.get(2).map_or("", |m| m.as_str()));
        out.push(head.into_iter().chain(body).collect::<Vec<_>>().join(" "));
    }
    out.retain(|s| {
        let t = s.trim_start();
        !t.is_empty() && !t.starts_with('$') && t.contains(char::is_whitespace)
    });
    out
}

/// File script shell (đuôi `.sh` / `.bash`, hoặc dòng `#!` gọi shell).
fn is_shell_script(path: &Path, text: &str) -> bool {
    path.extension()
        .is_some_and(|e| matches!(e.to_str(), Some("sh" | "bash" | "zsh")))
        || text.lines().next().is_some_and(|l| {
            l.starts_with("#!") && SHELLS.iter().any(|s| l.split(['/', ' ']).any(|w| w == *s))
        })
}

/// Cờ của grep / rg chỉ in tên file / số dòng khớp / mã thoát, không in nội dung.
fn metadata_only(cmd: &str, args: &[String]) -> bool {
    matches!(cmd, "grep" | "egrep" | "fgrep" | "rg" | "ag")
        && args.iter().any(|a| {
            matches!(
                a.as_str(),
                "--files-with-matches" | "--files-without-match" | "--count" | "--quiet"
            ) || (!a.starts_with("--")
                && a.starts_with('-')
                && a[1..].chars().all(|c| c.is_ascii_alphabetic())
                && a[1..].contains(['l', 'L', 'c', 'q']))
        })
}

/// Lệnh docker / compose làm mất dữ liệu (volume) hoặc in bí mật (`compose config`).
fn docker_data(cmd: &str, args: &[String]) -> Option<Verdict> {
    let words: Vec<&str> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();
    let compose = cmd.ends_with("-compose") || words.first() == Some(&"compose");
    let sub: Vec<&str> = if compose && !cmd.ends_with("-compose") {
        words[1..].to_vec()
    } else {
        words.clone()
    };
    let volumes = has(args, "--volumes") || has(args, "-v") || short_flag_has(args, 'v');
    let lost = match sub.as_slice() {
        ["down", ..] | ["rm", ..] if compose && volumes => true,
        ["volume", "rm" | "remove" | "prune", ..] => true,
        ["system", "prune", ..] if has(args, "--volumes") => true,
        _ => false,
    };
    if lost {
        return ask(
            "docker.volume-delete",
            "Lệnh xoá volume docker (dữ liệu DB / upload trong container mất hẳn). Hỏi người dùng trước; chỉ cần dừng container thì bỏ `-v` / `--volumes`.",
        );
    }
    const SAFE: &[&str] = &[
        "--services",
        "--volumes",
        "--no-interpolate",
        "-q",
        "--quiet",
        "--images",
        "--profiles",
        "--networks",
        "--hash",
    ];
    if compose && sub.first() == Some(&"config") && !args.iter().any(|a| SAFE.contains(&a.as_str()))
    {
        return deny(
            "secret.read",
            "`docker compose config` in cấu hình đã thay biến môi trường (mật khẩu / token trong .env). Dùng `docker compose config --no-interpolate` hoặc `--services`.",
        );
    }
    None
}

impl Guard<'_> {
    /// Lệnh chạy ở chỗ khác: ssh, container / pod, file script, chuỗi lệnh trong code; và lệnh
    /// docker làm mất dữ liệu.
    pub(super) fn check_wrapped(&self, cmd: &str, args: &[String], cx: &Ctx) -> Option<Verdict> {
        let depth = cx.depth;
        if depth > 4 {
            return deny(
                "shell.nested",
                "Lệnh lồng quá sâu, không kiểm được. Hãy chạy lệnh trực tiếp.",
            );
        }
        if cmd == "ssh"
            && let Some((host, remote)) = ssh_remote(args)
        {
            let label = format!("chạy trên máy {host} qua ssh");
            let runs_stdin = remote.as_deref().is_none_or(|r| {
                let p = parse(r);
                p.segments.len() == 1
                    && p.segments[0]
                        .words
                        .first()
                        .is_some_and(|w| SHELLS.contains(&basename(w)))
            });
            let stdin = cx.stdin.iter().filter(|_| runs_stdin);
            for script in remote.iter().chain(stdin) {
                if let Some(v) = self.check_script(script, depth + 1, &mut foreign_state()) {
                    return relabel(v, &label, true);
                }
            }
            return None;
        }
        if matches!(
            cmd,
            "docker" | "podman" | "docker-compose" | "podman-compose" | "kubectl" | "oc"
        ) {
            if let Some(v) = docker_data(cmd, args).filter(|_| cmd != "kubectl" && cmd != "oc") {
                return Some(v);
            }
            if let Some((label, inner)) = container_inner(cmd, args) {
                let s = strip(&inner);
                if s.words.is_empty() {
                    return None;
                }
                let inner_cx = Ctx {
                    depth: depth + 1,
                    ..*cx
                };
                let v =
                    self.check_command(&s.words, &s.env, s.dynamic, &inner_cx, &foreign_state());
                return v.and_then(|v| relabel(v, &format!("chạy trong {label}"), true));
            }
        }
        None
    }

    /// `python -c` / `ruby -e` / `node -e`: kiểm các chuỗi lệnh shell mà code đưa cho
    /// `os.system` / `subprocess` / backtick...
    pub(super) fn check_inline_shell(
        &self,
        code: &str,
        depth: usize,
        st: &State,
    ) -> Option<Verdict> {
        for s in shell_strings(code) {
            if let Some(v) = self.check_script(&s, depth + 1, &mut st.clone()) {
                return relabel(v, "lệnh shell trong code chạy trực tiếp", false);
            }
        }
        None
    }

    /// `bash x.sh` / `source x.sh` / `./x.sh`: đọc file script và kiểm từng lệnh. Lệnh nguy hiểm
    /// trong script thì hỏi người dùng (script có thể do người dùng viết); đụng guard thì chặn.
    pub(super) fn check_script_file(
        &self,
        raw: &str,
        st: &State,
        depth: usize,
        must_be_shell: bool,
    ) -> Option<Verdict> {
        const MAX_BYTES: u64 = 512 * 1024;
        let Target::Paths(paths) = self.resolve(st, raw) else {
            return None;
        };
        let [path] = paths.as_slice() else {
            return None;
        };
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() > MAX_BYTES {
            return None;
        }
        let text = String::from_utf8_lossy(&std::fs::read(path).ok()?).into_owned();
        if must_be_shell && !is_shell_script(path, &text) {
            return None;
        }
        let v = self.check_script(&text, depth + 1, &mut st.clone())?;
        let label = format!("script `{raw}`");
        if v.ask || v.id.starts_with("guard.") {
            return relabel(v, &label, false);
        }
        ask(
            &v.id,
            format!(
                "({label}) {} Script này có lệnh trên: hỏi người dùng trước khi chạy.",
                v.reason
            ),
        )
    }

    /// Lệnh in nội dung file bí mật (`cat .env`, `grep KEY ~/.aws/credentials`).
    pub(super) fn check_secret_read(
        &self,
        cmd: &str,
        args: &[String],
        st: &State,
    ) -> Option<Verdict> {
        if !READERS.contains(&cmd) || metadata_only(cmd, args) {
            return None;
        }
        let explicit_pattern = args.iter().any(|a| {
            matches!(
                a.as_str(),
                "-e" | "--regexp" | "-f" | "--file" | "--expression"
            )
        });
        let mut skip_pattern = PATTERN_FIRST.contains(&cmd) && !explicit_pattern;
        let mut skip_next = false;
        for a in args {
            if skip_next {
                skip_next = false;
                continue;
            }
            if matches!(a.as_str(), "-e" | "--regexp" | "--expression") {
                skip_next = true;
                continue;
            }
            if a.starts_with('-') {
                continue;
            }
            if skip_pattern {
                skip_pattern = false;
                continue;
            }
            let Target::Paths(paths) = self.resolve(st, a) else {
                continue;
            };
            if paths.iter().any(|p| (self.is_sensitive)(p)) {
                return deny(
                    "secret.read",
                    format!(
                        "`{a}` là file chứa bí mật (.env / khoá / credentials): AI không đọc nội dung. Cần biết có biến nào thì dùng `grep -c` / `grep -l`, xem file mẫu (.env.example), hoặc hỏi người dùng tên biến."
                    ),
                );
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn tach_lenh_ssh_va_container() {
        assert_eq!(
            ssh_remote(&w(&[
                "-p", "22", "-i", "k", "web01", "git", "reset", "--hard"
            ])),
            Some(("web01".into(), Some("git reset --hard".into())))
        );
        assert_eq!(ssh_remote(&w(&["web01"])), Some(("web01".into(), None)));
        let (l, i) = container_inner(
            "docker",
            &w(&[
                "compose", "-f", "x.yml", "exec", "-T", "app", "bash", "-c", "ls",
            ]),
        )
        .unwrap();
        assert_eq!((l.as_str(), i.len()), ("container app", 3));
        let (_, i) = container_inner(
            "docker",
            &w(&["run", "--rm", "-it", "-v", "a:/b", "img", "rm", "-rf", "/"]),
        )
        .unwrap();
        assert_eq!(i, w(&["rm", "-rf", "/"]));
        let (_, i) = container_inner(
            "kubectl",
            &w(&["exec", "-it", "pod", "--", "sh", "-c", "x"]),
        )
        .unwrap();
        assert_eq!(i, w(&["sh", "-c", "x"]));
        assert!(container_inner("docker", &w(&["ps"])).is_none());
    }

    #[test]
    fn lay_chuoi_lenh_trong_code() {
        let s = shell_strings("import os; os.system('git reset --hard')");
        assert!(s.contains(&"git reset --hard".to_string()));
        let s = shell_strings("import subprocess; subprocess.run([\"git\", \"push\", \"-f\"])");
        assert!(s.contains(&"git push -f".to_string()));
        let s = shell_strings("require('child_process').spawnSync('git', ['reset', '--hard'])");
        assert!(s.contains(&"git reset --hard".to_string()));
        assert!(shell_strings("print('hello world')").is_empty());
        assert!(shell_strings("puts `rm -rf ~`").contains(&"rm -rf ~".to_string()));
    }
}
