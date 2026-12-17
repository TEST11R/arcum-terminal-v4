//! Connector agent.
//! `enroll` spends a one-time token in SSDB.
//! `exec` runs one program on this host under a live terminal lease. No shell.

use std::env;
use std::io::{self, Read};
use std::process::ExitCode;

use arcum_connector::{
    exec_leased, heartbeat, host_facts, lab, package_count, pty_exchange, service_count,
    spend_enrollment,
};
use arcum_domain::{generate_connector_key, parse_token, sign_connector, verify_connector};
use arcum_store::Directory;

fn main() -> ExitCode {
    if std::env::args_os().skip(1).eq([std::ffi::OsString::from("--version")]) {
        println!("arcum-connector {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("arcum-connector: {error}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        #[cfg(all(feature = "horizon-lab", target_os = "linux"))]
        Some("horizon-gated-read") => {
            let config = args.next().ok_or("horizon-gated-read requires protected CONFIG")?;
            if args.next().is_some() {return Err("unexpected gated read arguments".into());}
            tokio::runtime::Builder::new_current_thread()
                .enable_all().build().map_err(|_| "destination runtime unavailable")?
                .block_on(arcum_connector::horizon_file_service::serve_gated_read(
                    std::path::Path::new(&config),
                )).map_err(|_| "gated read refused or uncertain".into())
        }
        #[cfg(all(feature = "horizon-lab", target_os = "linux"))]
        Some("horizon-scoped-read") => {
            let config = args.next().ok_or("horizon-scoped-read requires protected CONFIG")?;
            if args.next().is_some() {
                return Err("horizon-scoped-read requires exactly one CONFIG".into());
            }
            tokio::runtime::Builder::new_current_thread()
                .enable_all().build().map_err(|_| "destination runtime unavailable")?
                .block_on(arcum_connector::horizon_file_service::serve_scoped_read(
                    std::path::Path::new(&config),
                )).map_err(|_| "scoped read refused or uncertain".into())
        }
        Some("horizon-files") => {
            let config = args.next().ok_or("horizon-files requires protected CONFIG")?;
            if args.next().is_some() {
                return Err("horizon-files requires exactly one CONFIG".into());
            }
            #[cfg(all(feature = "horizon-lab", target_os = "linux"))]
            {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .enable_all().build().map_err(|_| "destination runtime unavailable")?;
                runtime.block_on(arcum_connector::horizon_file_service::serve(
                    std::path::Path::new(&config),
                )).map_err(|_| "Horizon destination service refused or uncertain".into())
            }
            #[cfg(not(all(feature = "horizon-lab", target_os = "linux")))]
            {
                let _ = config;
                Err("horizon-files requires a Horizon-enabled Linux binary".into())
            }
        }
        Some("enroll") => enroll(args),
        Some("enroll-stdin") => {
            let token = read_enrollment_ticket(io::stdin().lock())?;
            enroll_with_ticket(&token, args)
        }
        Some("exec") => exec(args),
        Some("heartbeat") => beat(args),
        Some("facts") => facts(args),
        Some("packages") => packages(args),
        Some("services") => services(args),
        Some("unit") => unit(args),
        Some("pkg") => pkg(args),
        Some("container") => container(args),
        Some("pty") => pty(args),
        _ => self_check(),
    }
}

fn self_check() -> Result<(), String> {
    let key = generate_connector_key();
    let public = key.verifying_key().to_bytes();
    let body = b"arcum-connector-enroll-v1";
    let signature = sign_connector(&key, body);
    verify_connector(&public, body, &signature).map_err(|_| "self-check failed".to_string())?;
    println!(
        "{}",
        serde_json::json!({
            "component": "arcum-connector",
            "public_key": hex::encode(public),
            "signed": true
        })
    );
    Ok(())
}

fn enroll(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let token = args
        .next()
        .ok_or("usage: arcum-connector enroll TOKEN PUBLIC_KEY_HEX [CAP...]")?;
    enroll_with_ticket(&token, args)
}

fn read_enrollment_ticket(reader: impl Read) -> Result<String, String> {
    // Canonical token is 101 bytes. Allow one LF from a protected text file.
    let mut payload = String::new();
    reader
        .take(103)
        .read_to_string(&mut payload)
        .map_err(|_| "invalid enrollment input")?;
    let token = payload.strip_suffix('\n').unwrap_or(&payload);
    if token.len() != 101 || parse_token(token).is_none() {
        return Err("invalid enrollment input".into());
    }
    let length = token.len();
    payload.truncate(length);
    Ok(payload)
}

fn enroll_with_ticket(token: &str, mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let public_hex = args.next().ok_or("public key")?;
    let public = hex::decode(public_hex).map_err(|_| "public key")?;
    if public.len() != 32 {
        return Err("public key".into());
    }
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&public);
    let requested: Vec<String> = args.collect();
    let path = env::var("ARCUM_SSDB_CONNECTION").map_err(|_| "ARCUM_SSDB_CONNECTION is unset")?;
    let store = Directory::open(path).map_err(|error| error.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "clock")?
        .as_secs();
    let server = spend_enrollment(&store, token, public_key, &requested, now)
        .map_err(|error| format!("{error:?}"))?;
    println!(
        "{}",
        serde_json::json!({"server_id": server, "enrolled": true})
    );
    Ok(())
}

fn beat(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let server = args
        .next()
        .ok_or("usage: arcum-connector heartbeat SERVER_ID")?;
    if args.next().is_some() {
        return Err("usage: arcum-connector heartbeat SERVER_ID".into());
    }
    let server = uuid::Uuid::parse_str(&server).map_err(|_| "server")?;
    let path = env::var("ARCUM_SSDB_CONNECTION").map_err(|_| "ARCUM_SSDB_CONNECTION is unset")?;
    let store = Directory::open(path).map_err(|error| error.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "clock")?
        .as_secs();
    let id = heartbeat(&store, server, now).map_err(|error| format!("{error:?}"))?;
    println!("{}", serde_json::json!({"id": id, "metric": "heartbeat"}));
    Ok(())
}

fn facts(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let server = one_server(args.next(), args.next().is_some(), "facts")?;
    let (_path, store, now) = open_store()?;
    let ids = host_facts(&store, server, now).map_err(|error| format!("{error:?}"))?;
    println!("{}", serde_json::json!({"ids": ids, "ok": true}));
    Ok(())
}

fn packages(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let server = one_server(args.next(), args.next().is_some(), "packages")?;
    let (_path, store, now) = open_store()?;
    let (id, count) = package_count(&store, server, now).map_err(|error| format!("{error:?}"))?;
    println!(
        "{}",
        serde_json::json!({"id": id, "metric": "packages", "value": count})
    );
    Ok(())
}

fn services(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let server = one_server(args.next(), args.next().is_some(), "services")?;
    let (_path, store, now) = open_store()?;
    let (id, count) = service_count(&store, server, now).map_err(|error| format!("{error:?}"))?;
    println!(
        "{}",
        serde_json::json!({"id": id, "metric": "services", "value": count})
    );
    Ok(())
}

fn unit(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let root = args.next().ok_or("usage: arcum-connector unit ROOT NAME start|stop")?;
    let name = args.next().ok_or("name")?;
    let action = args.next().ok_or("start|stop")?;
    if args.next().is_some() {
        return Err("usage: arcum-connector unit ROOT NAME start|stop".into());
    }
    let running = match action.as_str() {
        "start" => true,
        "stop" => false,
        _ => return Err("start|stop".into()),
    };
    lab::set_lab_unit(std::path::Path::new(&root), &name, running).map_err(|error| format!("{error:?}"))?;
    println!("{}", serde_json::json!({"unit": name, "running": running, "host_systemd": false}));
    Ok(())
}

fn pkg(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let root = args.next().ok_or("usage: arcum-connector pkg ROOT NAME install|remove")?;
    let name = args.next().ok_or("name")?;
    let action = args.next().ok_or("install|remove")?;
    if args.next().is_some() {
        return Err("usage: arcum-connector pkg ROOT NAME install|remove".into());
    }
    let installed = match action.as_str() {
        "install" => true,
        "remove" => false,
        _ => return Err("install|remove".into()),
    };
    lab::set_lab_package(std::path::Path::new(&root), &name, installed).map_err(|error| format!("{error:?}"))?;
    println!("{}", serde_json::json!({"package": name, "installed": installed, "host_dpkg": false}));
    Ok(())
}

fn container(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let root = args.next().ok_or("usage: arcum-connector container ROOT NAME start|stop")?;
    let name = args.next().ok_or("name")?;
    let action = args.next().ok_or("start|stop")?;
    if args.next().is_some() {
        return Err("usage: arcum-connector container ROOT NAME start|stop".into());
    }
    let running = match action.as_str() {
        "start" => true,
        "stop" => false,
        _ => return Err("start|stop".into()),
    };
    lab::set_lab_container(std::path::Path::new(&root), &name, running).map_err(|error| format!("{error:?}"))?;
    println!("{}", serde_json::json!({"container": name, "running": running, "docker": false}));
    Ok(())
}

fn pty(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let server = args
        .next()
        .ok_or("usage: arcum-connector pty SERVER_ID PROGRAM [ARG...] -- TEXT")?;
    let server = uuid::Uuid::parse_str(&server).map_err(|_| "server")?;
    let mut words = Vec::new();
    let mut input = None;
    let mut split = false;
    for arg in args {
        if !split && arg == "--" {
            split = true;
            continue;
        }
        if split {
            if input.is_some() {
                return Err("usage: arcum-connector pty SERVER_ID PROGRAM [ARG...] -- TEXT".into());
            }
            input = Some(arg);
        } else {
            words.push(arg);
        }
    }
    let program = words.first().cloned().ok_or("program")?;
    let program_args = words.into_iter().skip(1).collect::<Vec<_>>();
    let text = input.ok_or("usage: arcum-connector pty SERVER_ID PROGRAM [ARG...] -- TEXT")?;
    if text.len() > 1024 {
        return Err("input".into());
    }
    let (_path, store, now) = open_store()?;
    let output = pty_exchange(
        &store,
        server,
        &program,
        &program_args,
        text.as_bytes(),
        now,
    )
    .map_err(|error| format!("{error:?}"))?;
    println!(
        "{}",
        serde_json::json!({"output": output, "remote": false, "ok": true})
    );
    Ok(())
}

fn one_server(id: Option<String>, extra: bool, command: &str) -> Result<uuid::Uuid, String> {
    let server = id.ok_or_else(|| format!("usage: arcum-connector {command} SERVER_ID"))?;
    if extra {
        return Err(format!("usage: arcum-connector {command} SERVER_ID"));
    }
    uuid::Uuid::parse_str(&server).map_err(|_| "server".into())
}

fn open_store() -> Result<(String, arcum_store::Directory, u64), String> {
    let path = env::var("ARCUM_SSDB_CONNECTION").map_err(|_| "ARCUM_SSDB_CONNECTION is unset")?;
    let store = arcum_store::Directory::open(&path).map_err(|error| error.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "clock")?
        .as_secs();
    Ok((path, store, now))
}

fn exec(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let server = args
        .next()
        .ok_or("usage: arcum-connector exec SERVER_ID PROGRAM [ARG...]")?;
    let server = uuid::Uuid::parse_str(&server).map_err(|_| "server")?;
    let program = args.next().ok_or("program")?;
    let program_args: Vec<String> = args.collect();
    let path = env::var("ARCUM_SSDB_CONNECTION").map_err(|_| "ARCUM_SSDB_CONNECTION is unset")?;
    let store = Directory::open(path).map_err(|error| error.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "clock")?
        .as_secs();
    let output = exec_leased(&store, server, &program, &program_args, now)
        .map_err(|error| format!("{error:?}"))?;
    println!("{}", serde_json::json!({"output": output, "ok": true}));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::read_enrollment_ticket;

    #[test]
    fn stdin_accepts_one_canonical_ticket_only() {
        let token = arcum_domain::format_token(uuid::Uuid::new_v4(), &[1; 32]);
        assert_eq!(read_enrollment_ticket(token.as_bytes()).unwrap(), token);
        assert_eq!(
            read_enrollment_ticket(format!("{token}\n").as_bytes()).unwrap(),
            token
        );
        assert!(read_enrollment_ticket(format!("{token}\n\n").as_bytes()).is_err());
        assert!(read_enrollment_ticket(format!("{token} extra").as_bytes()).is_err());
        assert!(read_enrollment_ticket(&[b'x'; 256][..]).is_err());
    }
}
