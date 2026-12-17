//! Private opt-in composition; there is no HTTP/browser installer route.

use super::{access_token, ArcumAuth};
use arcum_store::{
    ship_authority::v2_application_link::{
        oauth_proof::VerifiedV2OAuthAssociation, V2ApplicationPin,
    },
    StoreError,
};
use std::io::{self, IsTerminal, Read};

fn bounded_local_admin(mut reader: impl Read) -> io::Result<String> {
    const TOKEN_LIMIT: u64 = 68; // canonical access bearer + optional single LF
    let invalid = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid private admin credential input",
        )
    };
    let mut text = String::new();
    reader
        .by_ref()
        .take(TOKEN_LIMIT + 1)
        .read_to_string(&mut text)
        .map_err(|_| invalid())?;
    if text.len() as u64 > TOKEN_LIMIT {
        return Err(invalid());
    }
    if text.ends_with('\n') {
        text.pop();
    }
    if !access_token(&text) {
        return Err(invalid());
    }
    Ok(text)
}

pub(crate) fn read_local_admin_stdin() -> io::Result<String> {
    let input = io::stdin();
    if input.is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "admin credential requires private non-terminal stdin",
        ));
    }
    bounded_local_admin(input.lock())
}

impl ArcumAuth {
    pub(crate) async fn verify_local_lab_admin(
        &self,
        first_party_admin_token: &str,
        approved: &V2ApplicationPin,
    ) -> Result<VerifiedV2OAuthAssociation, StoreError> {
        self.v2_directory
            .as_ref()
            .ok_or(StoreError::Denied)?
            .verify_v2_oauth_association(first_party_admin_token, approved)
            .await
            .map_err(|_| StoreError::Denied)
    }
}

#[cfg(test)]
#[test]
fn local_lab_admin_stdin_accepts_only_one_bounded_bearer() {
    let fixture = format!("at_{}", "0".repeat(64));
    assert!(bounded_local_admin(fixture.as_bytes()).is_ok());
    assert!(bounded_local_admin(format!("{fixture}\n").as_bytes()).is_ok());
    for invalid in [
        String::new(),
        format!("Bearer {fixture}"),
        format!("{fixture}\nextra"),
        format!(" {fixture}"),
        format!("{fixture}\r\n"),
        format!("{fixture}\n\n"),
        format!("{fixture}0"),
    ] {
        let result = bounded_local_admin(invalid.as_bytes());
        assert!(result.is_err(), "noncanonical input was accepted");
    }
}
