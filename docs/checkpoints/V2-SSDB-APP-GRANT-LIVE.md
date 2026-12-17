# Live canonical SSDB check for the V2 app and resource grant

The new opt-in `mapper_live` fixture runs the actual pinned SSDB engine in an isolated laboratory directory. It enrolls two separate Ship racks and gives each its required active Master. A valid installation link alone is insufficient for FileRead permission. With this app's separate exact resource-grant record present, authorization succeeds; a different Ship or connector generation is denied. Revoking the grant leaves the app link readable but denies the resource grant.

The locked offline Rust 1.89.0 probe built from these sources and ran against the canonical SSDB engine from revision `8cf908cdb58191fc8eaae2d98c18da84b4f1ba90`. Test `native_v2_app_link_and_resource_grant_are_independent` completed in 22.99 seconds: one passed, no failed, six filtered. Probe SHA-256 `9b6de63b47d424733960ce6a5f966facd7aa0ec7042e136b913260df8724bcac`. No customer data or live service was touched.

This verifies real scoped storage authorization and revocation, not a complete protected Terminal startup, a deployed authority, or a cross-host signed FileRead.
