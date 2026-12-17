use arcum_control::{open_store, serve, AppState};
use arcum_domain::Panel;

#[tokio::main]
async fn main() {
    if std::env::args_os().skip(1).eq([std::ffi::OsString::from("--version")]) {
        println!("arcum-admin {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if std::env::args_os().nth(1).is_some_and(|value| value == "review-v2-lab-file-read") {
        #[cfg(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client", feature = "file-driver-enrollment-review", feature = "v2-app-registration-review"))]
        {
            if let Err(error) = arcum_control::native_admin::v2_file_read_review::run(
                std::env::args_os().skip(2),
            ).await {
                eprintln!("{error}");
                std::process::exit(1);
            }
            return;
        }
        #[cfg(not(all(target_os = "linux", feature = "horizon-lab", feature = "mini-horizon-v2-client", feature = "file-driver-enrollment-review", feature = "v2-app-registration-review")))]
        {
            eprintln!("review-v2-lab-file-read requires both reviewed V2 authority features");
            std::process::exit(1);
        }
    }
    if let Some(path) = std::env::var_os("ARCUM_NATIVE_ADMIN_CONFIG") {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        if args.len() == 2 && args[0] == "import-grant" {
            arcum_control::native_admin::import_grant(
                std::path::Path::new(&path),
                std::path::Path::new(&args[1]),
            )
            .expect("signed grant import");
            return;
        }
        assert!(args.is_empty(), "unsupported native Administration command");
        arcum_control::native_admin::serve_native_admin(std::path::Path::new(&path))
            .await
            .expect("native Administration listener");
        return;
    }
    let bind = std::env::var("ARCUM_ADMIN_BIND").unwrap_or_else(|_| "127.0.0.1:8081".into());
    let bind = bind.parse().expect("ARCUM_ADMIN_BIND");
    let mut state = AppState {
        panel: Panel::Platform,
        bind,
        store: open_store(),
        platform_token: std::env::var("ARCUM_PLATFORM_TOKEN").ok(),
        installed: std::env::var("ARCUM_INSTALLED").unwrap_or_else(|_| env!("CARGO_PKG_VERSION").into()),
        ..AppState::bare(Panel::Platform)
    };
    if let Ok(root) = std::env::var("ARCUM_FILES_ROOT") {
        state.files_root = Some(root.into());
    }
    if let Ok(text) = std::env::var("ARCUM_RELEASE_PUBLIC") {
        if let Ok(bytes) = hex::decode(text) {
            if bytes.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                state.release_public = Some(key);
            }
        }
    }
    serve(state).await.expect("platform listener");
}
