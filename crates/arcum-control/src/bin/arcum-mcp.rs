use std::{env, io, process::ExitCode};

use arcum_control::mcp_stdio::serve_stdio;
use arcum_store::Directory;

fn main() -> ExitCode {
    let Some(path) = env::var_os("ARCUM_SSDB_CONNECTION") else {
        eprintln!("ARCUM_SSDB_CONNECTION is required");
        return ExitCode::FAILURE;
    };
    let Ok(token) = env::var("ARCUM_MCP_SESSION_TOKEN") else {
        eprintln!("ARCUM_MCP_SESSION_TOKEN is required");
        return ExitCode::FAILURE;
    };
    if token.is_empty() || token.len() > 128 {
        eprintln!("Invalid ARCUM_MCP_SESSION_TOKEN");
        return ExitCode::FAILURE;
    }
    let Ok(store) = Directory::open_read_only(path) else {
        eprintln!("Arcum Directory unavailable");
        return ExitCode::FAILURE;
    };
    if serve_stdio(&store, &token, io::stdin().lock(), io::stdout().lock()).is_err() {
        eprintln!("MCP stdio transport failed");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
