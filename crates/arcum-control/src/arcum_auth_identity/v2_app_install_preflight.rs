//! Internal joined review for the first V2 app association.
//! This does not install an app, enable a provider, or issue a resource grant.

use crate::native_runtime::now;
use arcum_domain::ship::ShipContext;
use arcum_store::ship_authority::v2_application_link::oauth_proof::VerifiedV2OAuthAssociation;
use arcum_store::{
    ship_authority::{
        runtime_registry::ShipRuntimeRegistry, v2_application_link::V2ApplicationPin,
    },
    v2_release_evidence::VerifiedV2Release,
    StoreError,
};
use std::num::NonZeroU64;
use uuid::Uuid;

fn evidence_matches(
    oauth: &VerifiedV2OAuthAssociation,
    release: &VerifiedV2Release,
    approved: &V2ApplicationPin,
    ship: Uuid,
    actor: Uuid,
    at: u64,
) -> bool {
    release.application() == approved
        && approved.deployment_revision == NonZeroU64::MIN
        && oauth.authorizes(ship, actor, release.application(), at)
}

/// Opaque read-only review. Holds the original typed proofs and scoped
/// registry so a delayed caller must repeat the same checks. A future writer
/// needs both proofs and its own same-snapshot native CAS; this is not a token
/// that authorizes a write and is not an HTTP/browser input.
#[must_use]
pub(crate) struct InitialV2AppInstallReview<'a> {
    registry: &'a ShipRuntimeRegistry,
    context: &'a ShipContext,
    oauth: &'a VerifiedV2OAuthAssociation,
    release: &'a VerifiedV2Release,
    approved: &'a V2ApplicationPin,
    expected_fence: NonZeroU64,
}

impl<'a> InitialV2AppInstallReview<'a> {
    pub(crate) fn prepare(
        registry: &'a ShipRuntimeRegistry,
        context: &'a ShipContext,
        oauth: &'a VerifiedV2OAuthAssociation,
        release: &'a VerifiedV2Release,
        approved: &'a V2ApplicationPin,
        expected_fence: NonZeroU64,
    ) -> Result<Self, StoreError> {
        let review = Self {
            registry,
            context,
            oauth,
            release,
            approved,
            expected_fence,
        };
        review.recheck()?;
        Ok(review)
    }

    pub(crate) fn recheck(&self) -> Result<(), StoreError> {
        self.check_evidence()?;
        self.registry.check_initial_v2_link_slot(
            self.context,
            self.expected_fence,
            self.approved,
        )?;
        // A successful native read must not renew the OAuth observation.
        self.check_evidence()
    }

    fn check_evidence(&self) -> Result<(), StoreError> {
        let at = now().ok_or(StoreError::Denied)?;
        if !evidence_matches(
            self.oauth,
            self.release,
            self.approved,
            self.context.ship_id(),
            self.context.user_id(),
            at,
        ) {
            return Err(StoreError::Denied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arcum_auth_identity::v2_oauth_fixture::joined_review_fixture;
    use arcum_domain::{sign_connector, token_hash};
    use arcum_store::v2_release_evidence::{verify_v2_release, TrustedV2Release};
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    #[tokio::test]
    async fn initial_v2_install_joins_both_exact_proofs_without_granting_access() {
        let (oauth, mut pin, ship, admin, observed) = joined_review_fixture().await;
        let engine = "8cf908cdb58191fc8eaae2d98c18da84b4f1ba90";
        let revision = "672fe9bf7a9ad8e5fde69ddd4329e412a6b29b59";
        let operations = b"inert package fixture, never executed";
        let digest = hex::encode(token_hash(operations));
        let artifact = serde_json::to_vec(&json!({
            "version":"4.2.3", "source_revision":revision, "engine_revision":engine,
            "format":3, "qualification":"lab-only", "files":{
                "ssdb":&digest,"arcum-operations":&digest,"arcum-admin":&digest,
                "arcum-connector":&digest,"arcum-mcp":&digest,"arcum-schema":&digest,
                "arcum-enroll":&digest
            }
        }))
        .unwrap();
        pin.release_manifest_sha256 = token_hash(&artifact);
        let signer = SigningKey::from_bytes(&[13; 32]);
        let approved = TrustedV2Release::reviewed_lab(
            &pin,
            signer.verifying_key().to_bytes(),
            "4.2.3",
            revision,
            engine,
        )
        .unwrap();
        let release = verify_v2_release(
            &approved,
            &artifact,
            &sign_connector(&signer, &artifact),
            operations,
        )
        .unwrap();

        assert!(evidence_matches(
            &oauth, &release, &pin, ship, admin, observed
        ));
        assert!(!evidence_matches(
            &oauth,
            &release,
            &pin,
            Uuid::new_v4(),
            admin,
            observed,
        ));
        assert!(!evidence_matches(
            &oauth,
            &release,
            &pin,
            ship,
            Uuid::new_v4(),
            observed,
        ));
        assert!(!evidence_matches(
            &oauth,
            &release,
            &pin,
            ship,
            admin,
            observed + 10,
        ));
        for different in [
            V2ApplicationPin {
                oauth_client: "cli_other".into(),
                ..pin.clone()
            },
            V2ApplicationPin {
                publisher: "other.publisher".into(),
                ..pin.clone()
            },
            V2ApplicationPin {
                manifest_fingerprint: [9; 32],
                ..pin.clone()
            },
            V2ApplicationPin {
                release_manifest_sha256: [9; 32],
                ..pin.clone()
            },
            V2ApplicationPin {
                deployment_revision: NonZeroU64::new(2).unwrap(),
                ..pin.clone()
            },
        ] {
            assert!(!evidence_matches(
                &oauth, &release, &different, ship, admin, observed,
            ));
        }

        // Three independently valid inputs don't compose if the authorized
        // OAuth client is not the one that the approved release pins.
        let other_client = V2ApplicationPin {
            oauth_client: "cli_other".into(),
            ..pin.clone()
        };
        let policy = TrustedV2Release::reviewed_lab(
            &other_client,
            signer.verifying_key().to_bytes(),
            "4.2.3",
            revision,
            engine,
        )
        .unwrap();
        let other = verify_v2_release(
            &policy,
            &artifact,
            &sign_connector(&signer, &artifact),
            operations,
        )
        .unwrap();
        assert!(!evidence_matches(
            &oauth,
            &other,
            &other_client,
            ship,
            admin,
            observed,
        ));
    }
}
