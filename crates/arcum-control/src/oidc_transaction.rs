//! Private, test-only OIDC transaction rehearsal. No token exchange or identity verification.
use arcum_domain::{random_secret, same_hash, token_hash};
use std::time::{Duration, Instant};
use uuid::Uuid;
const TTL: Duration = Duration::from_secs(300);
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Clone, Copy)]
struct Context {
    // Exact Operations tenant and server-verified initiator binding.
    tenant: Uuid,
    initiator: [u8; 32],
}
#[derive(Clone, Copy)]
struct Pins<'a> {
    issuer: &'a str,
    redirect: &'a str,
}
struct Request {
    state: String,
    nonce: String,
    challenge: String,
}
struct Callback<'a> {
    pin: Pins<'a>,
    ctx: Context,
    state: &'a str,
    code: &'a str,
}
struct Exchange {
    code: String,
    expected_nonce: String,
    verifier: String,
}
struct Slot<'a>(Option<Pending<'a>>);
struct Pending<'a> {
    pin: Pins<'a>,
    ctx: Context,
    started: Instant,
    deadline: Instant,
    state_hash: [u8; 32],
    nonce: String,
    verifier: String,
}
#[derive(Debug, Eq, PartialEq)]
enum Error {
    Configuration,
    Callback,
    Expired,
    Consumed,
}

impl<'a> Slot<'a> {
    fn begin(pin: Pins<'a>, ctx: Context, now: Instant) -> Result<(Self, Request), Error> {
        // Complete URL validation, exact provider registration, and no discovery
        // are prerequisites for any future caller; this only rejects bad inputs.
        if ctx.tenant.is_nil()
            || ctx.initiator == [0; 32]
            || !valid_pin(pin.issuer)
            || !valid_pin(pin.redirect)
        {
            return Err(Error::Configuration);
        }
        let deadline = now.checked_add(TTL).ok_or(Error::Configuration)?;
        let state = encode(&random_secret());
        let nonce = encode(&random_secret());
        let verifier = encode(&random_secret());
        let challenge = s256(&verifier);
        Ok((
            Self(Some(Pending {
                pin,
                ctx,
                started: now,
                deadline,
                state_hash: token_hash(state.as_bytes()),
                nonce: nonce.clone(),
                verifier,
            })),
            Request {
                state,
                nonce,
                challenge,
            },
        ))
    }
    fn consume(&mut self, callback: Callback<'_>, now: Instant) -> Result<Exchange, Error> {
        let p = self.0.as_ref().ok_or(Error::Consumed)?;
        if now < p.started || now >= p.deadline {
            self.0 = None;
            return Err(Error::Expired);
        }
        if callback.pin.issuer != p.pin.issuer
            || callback.pin.redirect != p.pin.redirect
            || callback.ctx.tenant != p.ctx.tenant
            || !same_hash(&callback.ctx.initiator, &p.ctx.initiator)
            || callback.state.len() != 43
            || !same_hash(&p.state_hash, &token_hash(callback.state.as_bytes()))
            || !(1..=4096).contains(&callback.code.len())
            || !callback.code.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Error::Callback);
        }
        let p = self.0.take().ok_or(Error::Consumed)?;
        Ok(Exchange {
            code: callback.code.into(),
            expected_nonce: p.nonce,
            verifier: p.verifier,
        })
    }
}
fn valid_pin(value: &str) -> bool {
    value.len() <= 2048
        && value
            .strip_prefix("https://")
            .is_some_and(|tail| !tail.is_empty() && !tail.starts_with('/'))
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'@' | 92))
}
fn s256(verifier: &str) -> String {
    encode(&token_hash(verifier.as_bytes()))
}
fn encode(raw: &[u8; 32]) -> String {
    let mut s = String::with_capacity(43);
    for chunk in raw.chunks(3) {
        let a = chunk[0];
        let b = chunk[1];
        let c = chunk.get(2).copied().unwrap_or(0);
        for v in [
            a >> 2,
            ((a & 3) << 4) | (b >> 4),
            ((b & 15) << 2) | (c >> 6),
        ] {
            s.push(ALPHABET[v as usize] as char);
        }
        if chunk.len() == 3 {
            s.push(ALPHABET[(c & 63) as usize] as char);
        }
    }
    s
}
const PIN: Pins<'static> = Pins {
    issuer: "https://issuer.example/oidc",
    redirect: "https://terminal.example/oidc/callback",
};
fn ctx() -> Context {
    Context {
        tenant: Uuid::from_u128(1),
        initiator: [9; 32],
    }
}

#[test]
fn pkce_uses_rfc7636_appendix_b() {
    assert_eq!(
        s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}

#[test]
fn bound_callback_consumes_once_and_preserves_nonce() {
    let now = Instant::now();
    let (mut slot, r) = Slot::begin(PIN, ctx(), now).unwrap();
    let valid = || Callback {
        pin: PIN,
        ctx: ctx(),
        state: &r.state,
        code: "fixture",
    };
    for c in [
        Callback {
            pin: Pins {
                issuer: "https://other.example",
                ..PIN
            },
            ..valid()
        },
        Callback {
            pin: Pins {
                redirect: "https://terminal.example/oidc/unexpected",
                ..PIN
            },
            ..valid()
        },
        Callback {
            ctx: Context {
                tenant: Uuid::from_u128(2),
                ..ctx()
            },
            ..valid()
        },
        Callback {
            ctx: Context {
                initiator: [8; 32],
                ..ctx()
            },
            ..valid()
        },
        Callback {
            state: "different",
            ..valid()
        },
    ] {
        assert!(matches!(slot.consume(c, now), Err(Error::Callback)));
    }
    let verified = slot.consume(valid(), now).unwrap();
    assert_eq!(s256(&verified.verifier), r.challenge);
    assert_eq!(verified.expected_nonce, r.nonce);
    assert_eq!(verified.code, "fixture");
    assert!(matches!(slot.consume(valid(), now), Err(Error::Consumed)));
}

#[test]
fn exact_expiry_discards_transaction() {
    let now = Instant::now();
    let (mut slot, r) = Slot::begin(PIN, ctx(), now).unwrap();
    let valid = || Callback {
        pin: PIN,
        ctx: ctx(),
        state: &r.state,
        code: "fixture",
    };
    assert!(matches!(
        slot.consume(valid(), now + TTL),
        Err(Error::Expired)
    ));
    assert!(matches!(slot.consume(valid(), now), Err(Error::Consumed)));
    assert!(matches!(
        Slot::begin(
            Pins {
                issuer: "http://issuer.example",
                ..PIN
            },
            ctx(),
            now
        ),
        Err(Error::Configuration)
    ));
}
