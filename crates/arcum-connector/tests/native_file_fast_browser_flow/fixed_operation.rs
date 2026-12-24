// Ignored test child only. No interpreter, filesystem input or command selection.
use std::io::{self, Read, Write};
use std::process::Command;

pub(super) fn command(cycle: usize) -> Command {
    assert!((1..=20).contains(&cycle));
    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .env_clear()
        .env("ARCUM_TEST_CYCLE", cycle.to_string())
        .args([
            "--exact",
            "fixed_operation::respond",
            "--ignored",
            "--nocapture",
            "--quiet",
        ]);
    child
}

fn serve(cycle: usize, mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    if !(1..=20).contains(&cycle) {
        return Err(invalid());
    }
    writeln!(output, "Arcum fixture ready")?;
    output.flush()?;
    let echo = format!("arcum-pty-cycle-{cycle:02}\n");
    let mut line = vec![0; echo.len()];
    input.read_exact(&mut line)?;
    if line != echo.as_bytes() {
        return Err(invalid());
    }
    output.write_all(&line)?;
    output.flush()?;

    // One fixed-size request after the echo. Reverse exactly 16 lowercase hex digits.
    let prefix = format!("probe-{cycle:02}-");
    let mut request = [0; 26];
    input.read_exact(&mut request)?;
    let digits = &request[9..25];
    if !request.starts_with(prefix.as_bytes())
        || request[25] != b'\n'
        || !digits
            .iter()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(invalid());
    }
    let answer: String = digits.iter().rev().map(|&b| char::from(b)).collect();
    writeln!(output, "done-{cycle:02}-{answer}")?;
    output.flush()?;
    // Keep the PTY alive for explicit close. Never process a second request.
    if input.read(&mut [0])? != 0 {
        return Err(invalid());
    }
    Ok(())
}

#[test]
#[ignore = "repeated Console child, requires supervisor cycle and PTY"]
fn respond() {
    let cycle = std::env::var("ARCUM_TEST_CYCLE").unwrap().parse().unwrap();
    serve(cycle, io::stdin().lock(), io::stdout().lock()).unwrap();
}

#[test]
fn exact_operation_only() {
    for cycle in 1..=20 {
        let echo = format!("arcum-pty-cycle-{cycle:02}\n");
        let request = format!("probe-{cycle:02}-0123456789abcdef\n");
        let input = format!("{echo}{request}");
        let mut out = Vec::new();
        serve(cycle, input.as_bytes(), &mut out).unwrap();
        assert_eq!(
            out,
            format!("Arcum fixture ready\n{echo}done-{cycle:02}-fedcba9876543210\n").as_bytes()
        );
        for bad in [
            echo.clone(),
            input.trim_end().to_owned(),
            input.replace('f', "Z"),
            format!("{echo}probe-00-0123456789abcdef\n"),
            request,
        ] {
            out.clear();
            assert!(serve(cycle, bad.as_bytes(), &mut out).is_err());
            assert!(!out.windows(5).any(|w| w == b"done-"));
        }
    }
}

#[test]
fn child_protocol_over_pipes() {
    use std::process::Stdio;
    let mut child = command(20)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"arcum-pty-cycle-20\nprobe-20-0123456789abcdef\n")
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("Arcum fixture ready\narcum-pty-cycle-20\ndone-20-fedcba9876543210\n"));
}
