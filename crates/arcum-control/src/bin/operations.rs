use arcum_control::{open_store, serve, AppState, DemoAuth};
use arcum_domain::Panel;

fn main() {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    #[cfg(all(feature = "horizon-lab", target_os = "linux"))]
    if command.as_deref() == Some(std::ffi::OsStr::new("file-owner-control")) {
        let Some(config) = args.next() else { std::process::exit(2) };
        if args.next().is_some() { std::process::exit(2); }
        if arcum_control::native_supervisor::service::owner::remote::serve(
            std::path::Path::new(&config),
        ).is_err() {
            eprintln!("private owner control refused or uncertain");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(all(feature = "horizon-lab", target_os = "linux"))]
    if command.as_deref() == Some(std::ffi::OsStr::new("file-scoped-observer")) {
        let Some(config) = args.next() else { std::process::exit(2) };
        let mut child = || args.next()?.into_string().ok()?.parse::<u32>().ok();
        let (Some(first),Some(second)) = (child(),child()) else { std::process::exit(2) };
        if args.next().is_some() { std::process::exit(2); }
        if arcum_control::native_supervisor::service::owner::closure::launcher::serve(
            std::path::Path::new(&config), [first,second],
        ).is_err() {
            eprintln!("scoped observation refused or uncertain");
            std::process::exit(1);
        }
        return;
    }
    if command.as_deref() == Some(std::ffi::OsStr::new("file-operation-approver")) {
        let config = args.next().expect("file-operation-approver requires protected CONFIG");
        assert!(args.next().is_none(), "file-operation-approver requires exactly one CONFIG");
        #[cfg(all(feature = "horizon-lab", target_os = "linux"))]
        {
            arcum_control::native_supervisor::service::operation_approval::producer::serve(
                std::path::Path::new(&config),
            ).expect("independent file operation approver refused or stopped");
            return;
        }
        #[cfg(not(all(feature = "horizon-lab", target_os = "linux")))]
        { let _ = config; panic!("file-operation-approver requires Horizon-enabled Linux"); }
    }
    if command.as_deref() == Some(std::ffi::OsStr::new("file-owner")) {
        let config = args.next().expect("file-owner requires protected CONFIG");
        assert!(args.next().is_none(), "file-owner requires exactly one CONFIG");
        #[cfg(all(feature = "horizon-lab", target_os = "linux"))]
        arcum_control::native_supervisor::service::owner::serve(std::path::Path::new(&config))
            .expect("independent file owner refused or stopped");
        #[cfg(not(all(feature = "horizon-lab", target_os = "linux")))]
        { let _ = config; panic!("file-owner requires Horizon-enabled Linux"); }
        return;
    }
    if command.as_deref() == Some(std::ffi::OsStr::new("supervisor")) {
        let config = args.next().expect("supervisor requires protected CONFIG");
        assert!(args.next().is_none(), "supervisor requires exactly one CONFIG");
        #[cfg(all(feature = "horizon-lab", target_os = "linux"))]
        arcum_control::native_supervisor::service::serve(std::path::Path::new(&config))
            .expect("independent native supervisor refused or stopped");
        #[cfg(not(all(feature = "horizon-lab", target_os = "linux")))]
        { let _ = config; panic!("supervisor requires Horizon-enabled Linux"); }
        return;
    }
    bridge_main();
}
#[tokio::main]
async fn bridge_main() {
    if std::env::args_os().skip(1).eq([std::ffi::OsString::from("--version")]) {
        println!("arcum-operations {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if let Some(path) = std::env::var_os("ARCUM_NATIVE_BRIDGE_CONFIG") {
        let path = std::path::Path::new(&path);
        if let Some(provision) = std::env::var_os("ARCUM_NATIVE_RUNTIME_CONFIG") {
            #[cfg(all(feature = "horizon-lab", target_os = "linux"))]
            arcum_control::native_provision::serve(path, std::path::Path::new(&provision))
                .await
                .expect("configured native Bridge listener");
            #[cfg(not(all(feature = "horizon-lab", target_os = "linux")))]
            {
                let _ = provision;
                panic!("configured runtime requires the Horizon-enabled Linux binary");
            }
        } else {
            arcum_control::native_runtime::serve_native(path)
                .await
                .expect("native Bridge listener");
        }
        return;
    }
    assert!(std::env::var_os("ARCUM_NATIVE_RUNTIME_CONFIG").is_none(),
        "runtime provisioning requires ARCUM_NATIVE_BRIDGE_CONFIG");
    let bind = std::env::var("ARCUM_OPERATIONS_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let bind = bind.parse().expect("ARCUM_OPERATIONS_BIND");
    let mut state = AppState {
        panel: Panel::Operations,
        bind,
        store: open_store(),
        platform_token: std::env::var("ARCUM_PLATFORM_TOKEN").ok(),
        ..AppState::bare(Panel::Operations)
    };
    state.demo_auth = DemoAuth::from_env().expect("demo credential configuration");
    state.file_browser_root =
        std::env::var_os("ARCUM_FILE_BROWSER_ROOT").map(std::path::PathBuf::from);
    if let Ok(root) = std::env::var("ARCUM_FILES_ROOT") {
        state.files_root = Some(root.into());
    }
    state.file_browser_write_enabled =
        std::env::var("ARCUM_FILE_BROWSER_WRITE").as_deref() == Ok("1");
    state.file_browser_trash_enabled =
        std::env::var("ARCUM_FILE_BROWSER_TRASH").as_deref() == Ok("1");
    serve(state).await.expect("operations listener");
}
