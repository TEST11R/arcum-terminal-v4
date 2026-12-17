//! Check existing Terminal format-3 installer evidence without staging,
//! executing binaries, touching a registry, or granting any authority.
//! A detached bundle signature does not attest the V2 app association.

use crate::ship_authority::v2_application_link::V2ApplicationPin;
use arcum_domain::{same_hash, token_hash, verify_execution_outcome};
use serde::Deserialize;

const MAX_MANIFEST_BYTES: usize = 65_536;
const MAX_OPERATIONS_BYTES: usize = 512 * 1024 * 1024;
const SUPPORTED_ENGINES: &[&str] = &[
    "8cf908cdb58191fc8eaae2d98c18da84b4f1ba90",
    "c79369139058319d808599322df94fa7bd1aa439",
    "c2715349e4b3fdcfb517e6e86fd7510bdac91742",
];

#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum ReleaseEvidenceError {
    #[error("invalid independent release policy")]
    Policy,
    #[error("invalid Terminal format-3 lab manifest")]
    Manifest,
    #[error("release does not match the independently approved reference")]
    Reference,
    #[error("release manifest signature rejected")]
    Signature,
    #[error("Operations executable does not match signed release")]
    Executable,
}

/// A trusted local approval maps one exact V2 application to one reviewed
/// Terminal release and one Ed25519 publisher key. Keep it in the existing
/// protected authority boundary, not in bundle metadata or caller JSON.
///
/// Format-3 manifests do not contain the publisher namespace, OAuth ID or
/// V2 application fingerprint. They are approved by this independent exact
/// mapping, not inferred from a PEM filename, package, or executable.
pub struct TrustedV2Release<'a> {
    application: &'a V2ApplicationPin,
    publisher_key: [u8; 32],
    product_version: &'a str,
    source_revision: &'a str,
    engine_revision: &'a str,
}

impl<'a> TrustedV2Release<'a> {
    pub fn reviewed_lab(
        application: &'a V2ApplicationPin,
        publisher_key: [u8; 32],
        product_version: &'a str,
        source_revision: &'a str,
        engine_revision: &'a str,
    ) -> Result<Self, ReleaseEvidenceError> {
        if publisher_key == [0; 32]
            || ![
                &application.tenant,
                &application.client,
                &application.publisher,
            ]
            .into_iter()
            .all(|value| logical_id(value))
            || application.oauth_client.is_empty()
            || application.oauth_client.len() > 128
            || !application
                .oauth_client
                .bytes()
                .all(|b| b.is_ascii_graphic())
            || application.manifest_fingerprint == [0; 32]
            || application.release_manifest_sha256 == [0; 32]
            || !valid_version(product_version)
            || !lower_hex(source_revision, 40)
            || !SUPPORTED_ENGINES.contains(&engine_revision)
        {
            return Err(ReleaseEvidenceError::Policy);
        }
        Ok(Self {
            application,
            publisher_key,
            product_version,
            source_revision,
            engine_revision,
        })
    }
}

fn logical_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.split('.').all(|part| {
            part.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn valid_version(value: &str) -> bool {
    let mut parts = value.split('.');
    (0..3).all(|_| {
        parts.next().is_some_and(|part| {
            (1..=9).contains(&part.len())
                && (part == "0" || !part.starts_with('0'))
                && part.bytes().all(|b| b.is_ascii_digit())
        })
    }) && parts.next().is_none()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest<'a> {
    format: u8,
    engine_revision: &'a str,
    qualification: &'a str,
    #[serde(borrow)]
    files: BundledFiles<'a>,
    version: &'a str,
    source_revision: &'a str,
}

/// Closed object schema catches duplicate, unknown and missing file keys.
/// Do not turn an artifact-supplied name into a filesystem path.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct BundledFiles<'a> {
    ssdb: &'a str,
    arcum_operations: &'a str,
    arcum_admin: &'a str,
    arcum_connector: &'a str,
    arcum_mcp: &'a str,
    arcum_schema: &'a str,
    arcum_enroll: &'a str,
}
impl BundledFiles<'_> {
    fn valid(&self) -> bool {
        [
            self.ssdb,
            self.arcum_operations,
            self.arcum_admin,
            self.arcum_connector,
            self.arcum_mcp,
            self.arcum_schema,
            self.arcum_enroll,
        ]
        .into_iter()
        .all(|sha| lower_hex(sha, 64))
    }
}

fn digest_hex(bytes: &[u8; 32]) -> [u8; 64] {
    let mut encoded = [0; 64];
    let digits = b"0123456789abcdef";
    for (i, byte) in bytes.iter().copied().enumerate() {
        encoded[2 * i] = digits[(byte >> 4) as usize];
        encoded[2 * i + 1] = digits[(byte & 15) as usize];
    }
    encoded
}

/// Opaque verification of a reviewed lab-only release. This value can only
/// be returned by the verifier; it does not deserialize an approval claim.
/// No production qualification or current Auth association is implied.
#[derive(Debug)]
pub struct VerifiedV2Release {
    application: V2ApplicationPin,
    product_version: String,
    source_revision: String,
    engine_revision: String,
    operations_sha256: [u8; 32],
}

impl VerifiedV2Release {
    pub fn application(&self) -> &V2ApplicationPin {
        &self.application
    }
    pub fn product_version(&self) -> &str {
        &self.product_version
    }
    pub fn source_revision(&self) -> &str {
        &self.source_revision
    }
    pub fn engine_revision(&self) -> &str {
        &self.engine_revision
    }
    pub fn operations_sha256(&self) -> &[u8; 32] {
        &self.operations_sha256
    }
}

/// Consumes the existing Ed25519 signature over the exact installer manifest
/// bytes (no reserialization). The caller supplies the bytes from a separately
/// opened regular Operations executable; no path, process or service is used
/// here. The other files' signed digests are parsed, not verified against disk.
/// The single-package version and source are approved claims, not reproducible
/// build evidence or a substitute for the installer's full bundle checks.
pub fn verify_v2_release(
    trusted: &TrustedV2Release<'_>,
    raw_manifest: &[u8],
    signature: &[u8; 64],
    operations: &[u8],
) -> Result<VerifiedV2Release, ReleaseEvidenceError> {
    if raw_manifest.is_empty() || raw_manifest.len() > MAX_MANIFEST_BYTES {
        return Err(ReleaseEvidenceError::Manifest);
    }
    // The domain helper computes plain SHA-256 of input; it does not prepend
    // the typed operation or any text domain separator.
    if !same_hash(
        &token_hash(raw_manifest),
        &trusted.application.release_manifest_sha256,
    ) {
        return Err(ReleaseEvidenceError::Reference);
    }
    verify_execution_outcome(&trusted.publisher_key, raw_manifest, signature)
        .map_err(|_| ReleaseEvidenceError::Signature)?;
    let manifest: Manifest<'_> =
        serde_json::from_slice(raw_manifest).map_err(|_| ReleaseEvidenceError::Manifest)?;
    if manifest.format != 3 || manifest.qualification != "lab-only" || !manifest.files.valid() {
        return Err(ReleaseEvidenceError::Manifest);
    }
    if manifest.version != trusted.product_version
        || manifest.source_revision != trusted.source_revision
        || manifest.engine_revision != trusted.engine_revision
    {
        return Err(ReleaseEvidenceError::Reference);
    }
    if operations.is_empty() || operations.len() > MAX_OPERATIONS_BYTES {
        return Err(ReleaseEvidenceError::Executable);
    }
    let operations_sha256 = token_hash(operations);
    if manifest.files.arcum_operations.as_bytes() != digest_hex(&operations_sha256) {
        return Err(ReleaseEvidenceError::Executable);
    }
    Ok(VerifiedV2Release {
        application: trusted.application.clone(),
        product_version: manifest.version.to_owned(),
        source_revision: manifest.source_revision.to_owned(),
        engine_revision: manifest.engine_revision.to_owned(),
        operations_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use arcum_domain::sign_connector;
    use ed25519_dalek::SigningKey;
    use std::num::{NonZeroU32, NonZeroU64};

    const VERSION: &str = "4.2.3";
    const REV: &str = "672fe9bf7a9ad8e5fde69ddd4329e412a6b29b59";
    const OTHER_REV: &str = "bb0ecb20d8a1284c17910debfbaea473287b1cee";
    const OPERATIONS: &[u8] = b"inert Operations fixture bytes, not an executable";

    fn manifest() -> serde_json::Value {
        let digest = std::str::from_utf8(&digest_hex(&token_hash(OPERATIONS)))
            .unwrap()
            .to_owned();
        serde_json::json!({
            "format": 3, "engine_revision": SUPPORTED_ENGINES[0], "qualification":"lab-only",
            "version": VERSION, "source_revision": REV,
            "files": {
                "ssdb": &digest, "arcum-operations": &digest, "arcum-admin": &digest,
                "arcum-connector": &digest, "arcum-mcp": &digest, "arcum-schema": &digest,
                "arcum-enroll": &digest,
            },
        })
    }

    fn approved_app(raw: &[u8]) -> V2ApplicationPin {
        V2ApplicationPin {
            tenant: "fixture.tenant".into(),
            client: "fixture.terminal".into(),
            publisher: "approved.fixture-publisher".into(),
            oauth_client: "fixture.oauth-terminal".into(),
            manifest_version: (NonZeroU32::MIN, 1, 2),
            manifest_fingerprint: [73; 32],
            release_manifest_sha256: token_hash(raw),
            deployment_revision: NonZeroU64::MIN,
        }
    }

    fn check(
        raw: &[u8],
        approved: &SigningKey,
        signing: &SigningKey,
    ) -> Result<VerifiedV2Release, ReleaseEvidenceError> {
        let app = approved_app(raw);
        let trusted = TrustedV2Release::reviewed_lab(
            &app,
            approved.verifying_key().to_bytes(),
            VERSION,
            REV,
            SUPPORTED_ENGINES[0],
        )
        .unwrap();
        verify_v2_release(&trusted, raw, &sign_connector(signing, raw), OPERATIONS)
    }

    #[test]
    fn exact_existing_detached_signature_binds_trusted_publisher_and_operations() {
        let raw = serde_json::to_vec_pretty(&manifest()).unwrap();
        let signing = SigningKey::from_bytes(&[44; 32]);
        let proof = check(&raw, &signing, &signing).unwrap();
        assert_eq!(proof.application(), &approved_app(&raw));
        assert_eq!(proof.application().publisher, "approved.fixture-publisher");
        assert_eq!(proof.application().manifest_fingerprint, [73; 32]);
        assert_eq!(proof.product_version(), VERSION);
        assert_eq!(proof.source_revision(), REV);
        assert_eq!(proof.engine_revision(), SUPPORTED_ENGINES[0]);
        assert_eq!(proof.operations_sha256(), &token_hash(OPERATIONS));
    }

    #[test]
    fn edited_bytes_valid_but_wrong_source_or_signer_and_wrong_binary_refused() {
        let raw = serde_json::to_vec(&manifest()).unwrap();
        let approved = SigningKey::from_bytes(&[45; 32]);
        let other = SigningKey::from_bytes(&[46; 32]);
        assert_eq!(
            check(&raw, &approved, &other).unwrap_err(),
            ReleaseEvidenceError::Signature
        );
        let app = approved_app(&raw);
        let trust = TrustedV2Release::reviewed_lab(
            &app,
            approved.verifying_key().to_bytes(),
            VERSION,
            REV,
            SUPPORTED_ENGINES[0],
        )
        .unwrap();
        let sig = sign_connector(&approved, &raw);
        let equivalent = serde_json::to_vec_pretty(&manifest()).unwrap();
        assert_eq!(
            verify_v2_release(
                &trust,
                &equivalent,
                &sign_connector(&approved, &equivalent),
                OPERATIONS
            )
            .unwrap_err(),
            ReleaseEvidenceError::Reference,
        );
        assert_eq!(
            verify_v2_release(&trust, &raw, &sig, b"other artifact").unwrap_err(),
            ReleaseEvidenceError::Executable,
        );
        let mut signed_other = manifest();
        signed_other["source_revision"] = OTHER_REV.into();
        let signed_other = serde_json::to_vec(&signed_other).unwrap();
        assert_eq!(
            check(&signed_other, &approved, &approved).unwrap_err(),
            ReleaseEvidenceError::Reference,
        );
    }

    #[test]
    fn malformed_signed_schemas_do_not_get_typed_evidence() {
        let signer = SigningKey::from_bytes(&[47; 32]);
        for (key, replacement) in [
            ("format", serde_json::json!(2)),
            ("qualification", serde_json::json!("production")),
            ("publisher", serde_json::json!("unsigned.claim")),
        ] {
            let mut candidate = manifest();
            candidate[key] = replacement;
            let raw = serde_json::to_vec(&candidate).unwrap();
            assert_eq!(
                check(&raw, &signer, &signer).unwrap_err(),
                ReleaseEvidenceError::Manifest
            );
        }
        let raw = serde_json::to_string(&manifest()).unwrap();
        let duplicated_binary = raw.replacen(
            "\"arcum-operations\":",
            &format!(
                "\"arcum-operations\":\"{}\",\"arcum-operations\":",
                "1".repeat(64)
            ),
            1,
        );
        assert_eq!(
            check(duplicated_binary.as_bytes(), &signer, &signer).unwrap_err(),
            ReleaseEvidenceError::Manifest
        );
        let oversized = vec![b' '; MAX_MANIFEST_BYTES + 1];
        assert_eq!(
            check(&oversized, &signer, &signer).unwrap_err(),
            ReleaseEvidenceError::Manifest
        );
    }

    #[test]
    fn does_not_accept_malformed_or_unsigned_local_policy() {
        let raw = serde_json::to_vec(&manifest()).unwrap();
        let signing = SigningKey::from_bytes(&[48; 32]);
        let key = signing.verifying_key().to_bytes();
        let mut app = approved_app(&raw);
        app.publisher = "UNAPPROVED / path".into();
        assert!(
            TrustedV2Release::reviewed_lab(&app, key, VERSION, REV, SUPPORTED_ENGINES[0]).is_err()
        );
        let app = approved_app(&raw);
        assert!(
            TrustedV2Release::reviewed_lab(&app, [0; 32], VERSION, REV, SUPPORTED_ENGINES[0])
                .is_err()
        );
        assert!(
            TrustedV2Release::reviewed_lab(&app, key, "04.2.3", REV, SUPPORTED_ENGINES[0]).is_err()
        );
        assert!(TrustedV2Release::reviewed_lab(&app, key, VERSION, REV, OTHER_REV).is_err());
        let trust =
            TrustedV2Release::reviewed_lab(&app, key, VERSION, REV, SUPPORTED_ENGINES[0]).unwrap();
        assert_eq!(
            verify_v2_release(&trust, &raw, &[0; 64], OPERATIONS).unwrap_err(),
            ReleaseEvidenceError::Signature
        );
    }
}
