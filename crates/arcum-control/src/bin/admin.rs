use arcum_control::{open_store, serve, AppState};
use arcum_domain::Panel;

#[tokio::main]
async fn main() {
    let bind = std::env::var("ARCUM_ADMIN_BIND").unwrap_or_else(|_| "127.0.0.1:8081".into());
    let bind = bind.parse().expect("ARCUM_ADMIN_BIND");
    let mut state = AppState {
        panel: Panel::Platform,
        bind,
        store: open_store(),
        platform_token: std::env::var("ARCUM_PLATFORM_TOKEN").ok(),
        installed: std::env::var("ARCUM_INSTALLED").unwrap_or_else(|_| "0.1.0".into()),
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
