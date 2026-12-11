//! Linux server-specific, bounded observation adapter. No arbitrary command,
//! arguments, service mutation, process inspection or raw journal extraction.
use crate::typed_read::ReadError;
use arcum_domain::server::{FilesystemMetrics, IoMetrics, NetworkTotals, ServerMetrics};
use std::{
    fs::File,
    io::Read,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
fn io() -> ReadError {
    ReadError::Io
}
fn proc(path: &str) -> Result<String, ReadError> {
    let mut s = String::new();
    File::open(path)
        .map_err(|_| io())?
        .take(65537)
        .read_to_string(&mut s)
        .map_err(|_| io())?;
    if s.len() > 65536 {
        return Err(io());
    }
    Ok(s)
}
fn unsigned(s: Option<&str>) -> Result<u64, ReadError> {
    s.ok_or_else(io)?.parse().map_err(|_| io())
}
fn fixed(s: &str, scale: u64) -> Result<u64, ReadError> {
    let (a, b) = s.split_once('.').ok_or_else(io)?;
    if b.len() > 3 || b.is_empty() || !b.bytes().all(|c| c.is_ascii_digit()) {
        return Err(io());
    }
    let a = a.parse::<u64>().map_err(|_| io())?;
    let frac = b.parse::<u64>().map_err(|_| io())?;
    a.checked_mul(scale)
        .and_then(|x| x.checked_add(frac * (scale / 10u64.pow(b.len() as u32))))
        .ok_or_else(io)
}
pub fn metrics() -> Result<Vec<u8>, ReadError> {
    let uptime = proc("/proc/uptime")?;
    let seconds = fixed(uptime.split_whitespace().next().ok_or_else(io)?, 1000)? / 1000;
    let stat = proc("/proc/stat")?;
    let mut lines = stat.lines();
    let mut fields = lines.next().ok_or_else(io)?.split_whitespace();
    if fields.next() != Some("cpu") {
        return Err(io());
    }
    let ticks = (0..8)
        .map(|_| unsigned(fields.next()))
        .collect::<Result<Vec<_>, _>>()?;
    let total = ticks
        .iter()
        .try_fold(0u64, |a, b| a.checked_add(*b))
        .ok_or_else(io)?;
    let idle = ticks[3].checked_add(ticks[4]).ok_or_else(io)?;
    let count = lines
        .filter(|l| {
            l.split_whitespace().next().is_some_and(|k| {
                k.strip_prefix("cpu")
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            })
        })
        .count();
    let mem = proc("/proc/meminfo")?;
    let kib = |key: &str| -> Result<u64, ReadError> {
        let mut rows = mem.lines().filter_map(|l| l.strip_prefix(key));
        let mut f = rows.next().ok_or_else(io)?.split_whitespace();
        let n = unsigned(f.next())?;
        if f.next() != Some("kB") || f.next().is_some() || rows.next().is_some() {
            return Err(io());
        }
        n.checked_mul(1024).ok_or_else(io)
    };
    let load = proc("/proc/loadavg")?;
    let mut f = load.split_whitespace();
    let mut averages = [0; 3];
    for a in &mut averages {
        *a = fixed(f.next().ok_or_else(io)?, 1000)?;
    }
    let m = ServerMetrics {
        uptime_seconds: seconds,
        logical_cpu_count: u32::try_from(count).map_err(|_| io())?,
        memory_total_bytes: kib("MemTotal:")?,
        memory_available_bytes: kib("MemAvailable:")?,
        cpu_total_ticks: total,
        cpu_idle_ticks: idle,
        load_milli: averages,
    };
    if !m.valid() {
        return Err(io());
    }
    serde_json::to_vec(&m).map_err(|_| io())
}
fn root_filesystem_metrics() -> Option<FilesystemMetrics> {
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(c"/".as_ptr(), stats.as_mut_ptr()) } != 0 {
        return None;
    }
    let stats = unsafe { stats.assume_init() };
    let total_bytes = (stats.f_blocks as u64).checked_mul(stats.f_frsize as u64)?;
    let available_bytes = (stats.f_bavail as u64).checked_mul(stats.f_frsize as u64)?;
    (total_bytes > 0 && available_bytes <= total_bytes).then_some(FilesystemMetrics {
        total_bytes,
        available_bytes,
    })
}

fn network_totals(input: &str) -> Result<NetworkTotals, ReadError> {
    let mut totals = NetworkTotals {
        received_bytes: 0,
        transmitted_bytes: 0,
    };
    let mut lines = input.lines();
    if !lines.next().is_some_and(|line| line.contains("Receive"))
        || !lines.next().is_some_and(|line| line.contains("bytes"))
    {
        return Err(io());
    }
    for line in lines {
        let (name, fields) = line.rsplit_once(':').ok_or_else(io)?;
        if name.trim() == "lo" {
            continue;
        }
        let mut counters = fields.split_whitespace();
        let rx = unsigned(counters.next())?;
        let tx = unsigned(counters.nth(7))?;
        totals.received_bytes = totals.received_bytes.checked_add(rx).ok_or_else(io)?;
        totals.transmitted_bytes = totals.transmitted_bytes.checked_add(tx).ok_or_else(io)?;
    }
    Ok(totals)
}

/// Optional passive telemetry. A missing or unreadable sensor is omitted.
pub fn io_metrics() -> Option<IoMetrics> {
    let root_filesystem = root_filesystem_metrics();
    let network = proc("/proc/net/dev")
        .and_then(|input| network_totals(&input))
        .ok();
    (root_filesystem.is_some() || network.is_some()).then_some(IoMetrics {
        root_filesystem,
        network,
    })
}

#[cfg(test)]
#[test]
fn passive_network_totals_exclude_loopback_and_reject_bad_counters() {
    let header = "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n";
    let sample = format!(
        "{header}lo: 100 0 0 0 0 0 0 0 900\neth0: 24 0 0 0 0 0 0 0 60\nwlan0: 6 0 0 0 0 0 0 0 3\n"
    );
    assert_eq!(
        network_totals(&sample).unwrap(),
        NetworkTotals {
            received_bytes: 30,
            transmitted_bytes: 63
        }
    );
    assert!(network_totals(&format!("{header}eth0: 1 2")).is_err());
}

/// systemctl show with fixed properties and a validated exact unit. No
/// shell or service lifecycle control; never interpret service output as a
/// command. Kill and reap on timeout. Bounded output is below pipe capacity.
pub(crate) fn service_status(unit: &str) -> Result<Vec<u8>, ReadError> {
    use arcum_domain::typed_read::ReadRequest;
    use std::os::fd::AsRawFd;
    ReadRequest::ServiceStatus {
        unit: unit.to_owned(),
    }
    .canonical_bytes()
    .map_err(|_| ReadError::Denied)?;
    let mut child = Command::new("/usr/bin/systemctl")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .env("SYSTEMD_COLORS", "0")
        .args([
            "--system",
            "--no-pager",
            "--no-ask-password",
            "show",
            "--property=LoadState,ActiveState,SubState",
            "--",
            unit,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| io())?;
    let result = (|| {
        let mut out = child.stdout.take().ok_or_else(io)?;
        let fd = out.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io());
        }
        let end = Instant::now() + Duration::from_secs(2);
        let mut bytes = Vec::new();
        let mut buf = [0u8; 512];
        loop {
            if Instant::now() >= end {
                return Err(ReadError::Stale);
            }
            match out.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    bytes.extend_from_slice(&buf[..n]);
                    if bytes.len() > 1024 {
                        return Err(io());
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(_) => return Err(io()),
            }
        }
        loop {
            if Instant::now() >= end {
                return Err(ReadError::Stale);
            }
            if let Some(status) = child.try_wait().map_err(|_| io())? {
                if !status.success() {
                    return Err(io());
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let s = std::str::from_utf8(&bytes).map_err(|_| io())?;
        let mut states = std::collections::BTreeMap::new();
        for line in s.lines() {
            let (k, v) = line.split_once('=').ok_or_else(io)?;
            if !matches!(k, "LoadState" | "ActiveState" | "SubState")
                || v.is_empty()
                || v.len() > 48
                || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || states.insert(k, v).is_some()
            {
                return Err(io());
            }
        }
        if states.len() != 3 {
            return Err(io());
        }
        serde_json::to_vec(&serde_json::json!({"unit":unit,"load":states["LoadState"],
            "active":states["ActiveState"],"substate":states["SubState"]}))
        .map_err(|_| io())
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

/// Kernel name/release are reported explicitly as such, not a guessed
/// distribution version. Metadata is bound to the same exact device pin.
pub(crate) fn describe(
    pin: &crate::typed_read::ReadPin<'_>,
    revision: u64,
    now: u64,
) -> Result<Vec<u8>, ReadError> {
    use arcum_domain::server::ServerDetails;
    use std::ffi::CStr;
    if pin.resource.resource_type.id != "server" {
        return Err(ReadError::Denied);
    }
    let mut u = std::mem::MaybeUninit::<libc::utsname>::zeroed();
    if unsafe { libc::uname(u.as_mut_ptr()) } != 0 {
        return Err(io());
    }
    let u = unsafe { u.assume_init() };
    let text = |a: &[libc::c_char]| -> Result<String, ReadError> {
        let bytes: Vec<u8> = a.iter().map(|b| *b as u8).collect();
        Ok(CStr::from_bytes_until_nul(&bytes)
            .map_err(|_| io())?
            .to_str()
            .map_err(|_| io())?
            .to_owned())
    };
    let m: ServerMetrics = serde_json::from_slice(&metrics()?).map_err(|_| io())?;
    let d = ServerDetails {
        resource: pin.local_resource,
        ship: pin.local_ship,
        resource_revision: pin.resource.revision,
        revision,
        connector: pin.local_connector,
        generation: pin.local_generation,
        host_identity: pin.local_host_identity,
        os_name: text(&u.sysname)?,
        os_version: text(&u.release)?,
        architecture: text(&u.machine)?,
        cpu_count: m.logical_cpu_count,
        ram_bytes: m.memory_total_bytes,
        observed_at: now,
    };
    if !d.valid() {
        return Err(io());
    }
    serde_json::to_vec(&d).map_err(|_| io())
}
