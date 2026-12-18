//! Chạy tiến trình con có giới hạn thời gian (git, linter). Lệnh chạy trong process group riêng:
//! quá giờ thì dừng cả các tiến trình con (`bundle exec`, `docker compose exec`...), và thời hạn
//! tính cả lúc đọc hết đầu ra (tiến trình con còn giữ pipe sau khi lệnh chính thoát).

use anyhow::{Context, Result, bail};
use std::io::{Read, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

pub struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Chạy `cmd` (gửi `input` vào stdin nếu có), chờ tối đa `limit`. `what` dùng trong thông báo lỗi.
pub fn run(
    mut cmd: Command,
    input: Option<Vec<u8>>,
    limit: Duration,
    what: &str,
) -> Result<Output> {
    cmd.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("không chạy được `{what}`"))?;
    if let Some(data) = input {
        let mut stdin = child
            .stdin
            .take()
            .with_context(|| format!("{what}: không mở được stdin"))?;
        // Ghi ở luồng riêng: lệnh có thể in ra trước khi đọc hết stdin (pipe đầy thì kẹt).
        std::thread::spawn(move || {
            let _ = stdin.write_all(&data);
        });
    }
    let (tx, rx) = std::sync::mpsc::channel();
    for (i, pipe) in [
        Box::new(child.stdout.take().context("không mở được stdout")?) as Box<dyn Read + Send>,
        Box::new(child.stderr.take().context("không mở được stderr")?),
    ]
    .into_iter()
    .enumerate()
    {
        let tx = tx.clone();
        let mut pipe = pipe;
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = tx.send((i, pipe.read_to_end(&mut b).map(|_| b)));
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
            bail!("`{what}` chạy quá {}s, đã dừng", limit.as_secs());
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let mut outs = [Vec::new(), Vec::new()];
    for _ in 0..2 {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok((i, r)) => outs[i] = r.with_context(|| format!("đọc đầu ra `{what}`"))?,
            Err(_) => {
                kill(&mut child);
                bail!(
                    "`{what}` chạy quá {}s (tiến trình con còn giữ đầu ra), đã dừng",
                    limit.as_secs()
                );
            }
        }
    }
    let [stdout, stderr] = outs;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qua_gio_thi_dung_ca_tien_trinh_con() {
        let mut c = Command::new("sh");
        c.args(["-c", "sleep 30 & sleep 30"]);
        let t = Instant::now();
        let e = run(c, None, Duration::from_millis(300), "sleep")
            .err()
            .unwrap();
        assert!(format!("{e:#}").contains("quá"), "{e:#}");
        assert!(t.elapsed() < Duration::from_secs(5));
        let mut c = Command::new("sh");
        c.args(["-c", "cat; echo err >&2"]);
        let o = run(c, Some(b"in".to_vec()), Duration::from_secs(10), "cat").unwrap();
        assert!(o.status.success());
        assert_eq!(
            (o.stdout.as_slice(), o.stderr.as_slice()),
            (&b"in"[..], &b"err\n"[..])
        );
    }
}
