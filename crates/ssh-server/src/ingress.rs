//! Who is allowed to reach the service, and who they are acting for.
//!
//! Gateway mode verifies a service credential and a signed principal assertion.
//! Standalone mode maps its configured bearer to a fixed local principal.
//! See the design's front-door contract for the deployment boundaries.
//!
//! In gateway mode, two separate facts have to hold before a request reaches a tool:
//!
//! - **The caller is the gateway.** A shared bearer establishes that, and it
//!   rotates, so replacing it does not require a synchronised restart.
//! - **The gateway says who it is acting for.** That arrives as a signed
//!   assertion the gateway mints and this service verifies against the
//!   gateway's published keys. It is not taken on trust from a header, because
//!   the principal is what every audit record attributes work to and what every
//!   policy decision is made about.
//!
//! The two are deliberately not the same check. A leaked bearer alone lets an
//! attacker reach the service; it does not let them name a principal, because
//! they cannot sign for one.
//!
//! Optionally, a gateway-mode service also accepts an access token Authentik
//! issued for it, presented as the bearer by a gateway that exchanged the
//! caller's own token. That token is both facts at once: Authentik signed it,
//! for this service, naming the caller and the exchanging client. It is only
//! considered when the bearer matches none of the shared credentials, so the
//! path above is unchanged.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse as _, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::{
    AlgorithmParameters, EllipticCurve, Jwk, JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use ssh_core::PrincipalId;
use subtle::ConstantTimeEq as _;
use tokio::sync::{Mutex, RwLock};
use url::Url;

use crate::mcp::AuthenticatedPrincipal;

/// Header the gateway puts its signed identity assertion in.
const IDENTITY_HEADER: &str = "x-mcp-identity";

/// Audience the gateway must mint identity assertions for.
///
/// An assertion minted for a sibling service is not accepted here: without an
/// audience, one upstream could replay a token it was legitimately given to
/// call another, and every service behind the gateway would share one identity
/// domain.
const AUDIENCE: &str = "mcp-ssh-rs";

/// Shortest bearer accepted, in bytes.
///
/// Not a strength estimate — it is the line below which a value is obviously
/// not a generated credential, and catching that at startup is better than
/// discovering it in an access log.
const MINIMUM_BEARER_BYTES: usize = 32;

/// Most JWKS bytes read before giving up.
const MAXIMUM_JWKS_BYTES: usize = 64 * 1024;

/// Tolerance for clock disagreement between the gateway and this service.
const CLOCK_SKEW: u64 = 30;

/// How long fetched keys are reused before being fetched again.
const KEY_CACHE_TTL: Duration = Duration::from_secs(300);

/// Least time between early Authentik key refreshes asked for by unknown key IDs.
const AUTHENTIK_EARLY_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// First and largest wait before retrying a failed Authentik key fetch.
const AUTHENTIK_RETRY_INITIAL: Duration = Duration::from_secs(1);
const AUTHENTIK_RETRY_MAXIMUM: Duration = Duration::from_secs(60);

/// Oldest held Authentik key set still trusted when refreshes keep failing,
/// in milliseconds of the service clock: two refresh intervals, so a key
/// withdrawn during an outage stops soon.
const AUTHENTIK_MAXIMUM_KEY_AGE_MILLIS: ssh_core::clock::Millis = 600_000;

/// Smallest RSA modulus accepted for an Authentik signature, in bits.
const MINIMUM_RSA_MODULUS_BITS: usize = 2048;

/// How long to wait before fetching again after a key was not found.
///
/// Without this, a token naming a key that does not exist — a stale client, or
/// somebody probing — turns every request into a fetch against the gateway.
const UNKNOWN_KEY_COOLDOWN: Duration = Duration::from_secs(5);

/// A shared credential a trusted peer presents, current and previous.
///
/// Two values so the credential can be rotated without a flag day: the new one
/// is issued, both are accepted while the peer picks it up, and the old one is
/// removed afterwards.
///
/// The gateway and dashboard proxy hold different values: reaching one surface
/// must not confer access to the other.
pub struct SharedBearer {
    current: [u8; 32],
    previous: Option<[u8; 32]>,
}

impl SharedBearer {
    pub fn new(current: String, previous: Option<String>) -> Result<Self, IngressError> {
        check_bearer(&current)?;
        let previous = previous
            .as_deref()
            .map(|previous| {
                check_bearer(previous)?;
                if previous == current {
                    return Err(IngressError::BearersIdentical);
                }
                Ok(digest(previous))
            })
            .transpose()?;
        Ok(Self {
            current: digest(&current),
            previous,
        })
    }

    pub fn accepts_authorization(&self, headers: &axum::http::HeaderMap) -> bool {
        let mut values = headers.get_all(axum::http::header::AUTHORIZATION).iter();
        let Some(value) = values.next() else {
            return false;
        };
        if values.next().is_some() {
            return false;
        }
        let Ok(raw) = value.to_str() else {
            return false;
        };
        let Some((scheme, token)) = raw.split_once(' ') else {
            return false;
        };
        scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() && self.accepts(token.as_bytes())
    }

    /// Whether a presented value is one of the accepted credentials.
    ///
    /// Digests are compared rather than the credentials themselves, in
    /// constant time. Comparing the values directly returns early when the
    /// lengths differ, which tells a caller how long the real credential is,
    /// and then leaks how long a common prefix is — enough to recover it byte
    /// by byte. A digest is the same size whatever was presented, so the
    /// comparison says only whether they matched.
    ///
    /// Keeping only digests also means the credential is not in memory after
    /// startup to be printed, logged, or dumped.
    #[must_use]
    pub fn accepts(&self, presented: &[u8]) -> bool {
        let presented = digest_bytes(presented);
        let mut matched = self.current.ct_eq(&presented);
        if let Some(previous) = self.previous.as_ref() {
            matched |= previous.ct_eq(&presented);
        }
        matched.into()
    }
}

/// Redacted, because these are derived from credentials.
impl std::fmt::Debug for SharedBearer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedBearer")
            .field("previous_configured", &self.previous.is_some())
            .finish()
    }
}

fn check_bearer(value: &str) -> Result<(), IngressError> {
    if value.len() < MINIMUM_BEARER_BYTES {
        return Err(IngressError::BearerTooShort {
            minimum: MINIMUM_BEARER_BYTES,
        });
    }
    // What an `Authorization` header can carry is what a credential may be made
    // of. A value with a control character or a non-ASCII byte passes a
    // whitespace check, is configured happily, and can then never be presented
    // in a header this service will read: a service that starts and refuses
    // every request, for a reason nothing reports.
    if value.bytes().any(|byte| !byte.is_ascii_graphic()) {
        return Err(IngressError::BearerNotHeaderSafe);
    }
    Ok(())
}

fn digest(value: &str) -> [u8; 32] {
    digest_bytes(value.as_bytes())
}

fn digest_bytes(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}

/// Where the gateway publishes its signing keys, and what it calls itself.
#[derive(Clone, Debug)]
pub struct IdentitySettings {
    pub jwks_url: Url,
    pub issuer: String,
}

impl IdentitySettings {
    /// Refuses settings this image cannot use before a verifier is built.
    pub fn validate(&self) -> Result<(), IngressError> {
        // HTTP is for a protected internal hop; HTTPS verifies the remote peer.
        if !matches!(self.jwks_url.scheme(), "http" | "https") {
            return Err(IngressError::JwksNotHttp);
        }
        if self.jwks_url.host().is_none()
            || !self.jwks_url.username().is_empty()
            || self.jwks_url.password().is_some()
            || self.jwks_url.query().is_some()
            || self.jwks_url.fragment().is_some()
        {
            return Err(IngressError::JwksUrlUnusable);
        }
        if self.issuer.trim().is_empty() {
            return Err(IngressError::IssuerBlank);
        }
        Ok(())
    }
}

/// Verifies the gateway's identity assertions.
pub struct IdentityVerifier {
    settings: IdentitySettings,
    client: reqwest::Client,
    keys: RwLock<KeyCache>,
    /// Held across a fetch, so a burst of requests is one fetch.
    ///
    /// The cache alone cannot bound this: every request in a burst reads it
    /// before any of them has written a result, so all of them see the same
    /// permission to fetch and all of them go. Holding this while fetching
    /// makes the rest wait for the answer the first is already getting, which
    /// is what stops an unknown key identifier turning a burst against this
    /// service into a burst against the gateway.
    refreshing: Mutex<()>,
}

#[derive(Debug, Default)]
struct KeyCache {
    set: Option<JwkSet>,
    fetched_at: Option<Instant>,
    unknown_key_until: Option<Instant>,
    /// When the gateway may be asked again after a fetch that failed.
    ///
    /// A fetch that errors, answers with something unparseable, or answers
    /// with too much is as good a reason not to ask again immediately as a
    /// key that was not in the answer. Without this, a key set that is down
    /// turns every request into another attempt at it.
    unavailable_until: Option<Instant>,
}

impl IdentityVerifier {
    pub fn new(settings: IdentitySettings) -> Result<Self, IngressError> {
        settings.validate()?;
        let client = reqwest::Client::builder()
            // The gateway is reached directly. A proxy discovered from the
            // environment would send key fetches somewhere else entirely.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| IngressError::HttpClient)?;
        Ok(Self {
            settings,
            client,
            keys: RwLock::new(KeyCache::default()),
            refreshing: Mutex::new(()),
        })
    }

    /// Reads the gateway's keys once, before anything depends on them.
    ///
    /// Not fatal, deliberately. This service and the gateway restart
    /// independently — a host reboot brings both up at once — and a service
    /// that refuses to start because the gateway has not finished starting is
    /// a crash loop that outlasts the condition causing it. What this buys is
    /// the operator hearing about an unreachable or misconfigured key set at
    /// boot rather than from the first agent to be refused.
    pub async fn warm(&self) {
        match self.fetch_keys().await {
            Ok(fetched) => {
                // Counted by what this service could actually verify with, not
                // by what the document contains. A set of keys none of which
                // can check a signature is a misconfiguration that would
                // otherwise be reported as success at boot and discovered as a
                // refusal by every caller afterwards.
                let usable = fetched
                    .keys
                    .iter()
                    .filter(|jwk| check_jwk(jwk).is_ok())
                    .count();
                let mut cache = self.keys.write().await;
                cache.set = Some(fetched);
                cache.fetched_at = Some(Instant::now());
                cache.unavailable_until = None;
                drop(cache);
                if usable == 0 {
                    tracing::error!(
                        url = %self.settings.jwks_url,
                        "the gateway published no key this service can verify with; every request will be refused until this is fixed"
                    );
                } else {
                    tracing::info!(keys = usable, "read the gateway's signing keys");
                }
            }
            Err(why) => {
                tracing::error!(
                    %why,
                    url = %self.settings.jwks_url,
                    "could not read the gateway's signing keys; every request will be refused until this is fixed"
                );
            }
        }
    }

    /// Reads an assertion and returns the principal it names.
    ///
    /// Every failure returns the same error to the caller's side of the wire;
    /// the distinctions here exist for the operator reading logs, not for a
    /// caller learning which part of its forgery was wrong.
    pub async fn verify(&self, token: &str) -> Result<PrincipalId, IdentityError> {
        let header = decode_header(token).map_err(|_| IdentityError::Unverifiable)?;
        if header.alg != Algorithm::EdDSA {
            return Err(IdentityError::Unverifiable);
        }
        let key_id = header.kid.ok_or(IdentityError::Unverifiable)?;
        let jwk = self.key(&key_id).await?;
        check_jwk(&jwk)?;
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| IdentityError::Unverifiable)?;

        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[self.settings.issuer.as_str()]);
        validation.set_audience(&[AUDIENCE]);
        validation.set_required_spec_claims(&["exp", "iat", "iss", "aud", "sub"]);
        validation.leeway = CLOCK_SKEW;
        let claims = decode::<Claims>(token, &key, &validation)
            .map_err(|_| IdentityError::Unverifiable)?
            .claims;

        // An assertion issued in the future is not a clock problem this service
        // can absorb; `leeway` already covers ordinary disagreement.
        let now = unix_now()?;
        if claims.iat > now.saturating_add(CLOCK_SKEW) || claims.exp <= claims.iat {
            return Err(IdentityError::Unverifiable);
        }
        PrincipalId::parse(&claims.sub).map_err(|_| IdentityError::Unverifiable)
    }

    /// The key a token names, fetching if the cache cannot answer.
    async fn key(&self, key_id: &str) -> Result<Jwk, IdentityError> {
        if let Some(answer) = self.cached(key_id).await {
            return answer;
        }

        // Whoever arrives first fetches; the rest wait and then read the cache
        // again, because by then it holds the answer they were about to ask
        // for. Without this, every request in a burst fetches.
        let _refreshing = self.refreshing.lock().await;
        if let Some(answer) = self.cached(key_id).await {
            return answer;
        }

        let fetched = match self.fetch_keys().await {
            Ok(fetched) => fetched,
            Err(why) => {
                let mut cache = self.keys.write().await;
                cache.unavailable_until = Instant::now().checked_add(UNKNOWN_KEY_COOLDOWN);
                return Err(why);
            }
        };
        let mut cache = self.keys.write().await;
        cache.unavailable_until = None;
        cache.set = Some(fetched);
        cache.fetched_at = Some(Instant::now());
        let found = cache
            .set
            .as_ref()
            .and_then(|set| set.find(key_id))
            .cloned()
            .ok_or(IdentityError::UnknownKey);
        if found.is_err() {
            cache.unknown_key_until = Instant::now().checked_add(UNKNOWN_KEY_COOLDOWN);
        }
        found
    }

    /// What the cache can say without fetching, if anything.
    async fn cached(&self, key_id: &str) -> Option<Result<Jwk, IdentityError>> {
        let now = Instant::now();
        let cache = self.keys.read().await;
        match cache.lookup(key_id, now) {
            // What the cache can already answer, it answers. A gateway that is
            // down does not make the keys it published before it went down any
            // less valid, and refusing work this service can still verify would
            // let a caller naming one key that does not exist decide that
            // everybody else's assertions stop working too.
            Lookup::Found(jwk) => Some(Ok(jwk.clone())),
            // A key that is missing from a fresh set is missing. Fetching again
            // immediately would let unknown key identifiers drive traffic at
            // the gateway.
            Lookup::Missing { may_refetch: false } => Some(Err(IdentityError::UnknownKey)),
            // Only where the answer would have to come from a fetch does a key
            // set that just failed to answer matter: the caller is refused
            // either way, and the difference is whether being refused costs the
            // gateway another request.
            Lookup::Missing { may_refetch: true } | Lookup::Stale => cache
                .unavailable_until
                .is_some_and(|until| until > now)
                .then_some(Err(IdentityError::KeysUnavailable)),
        }
    }

    async fn fetch_keys(&self) -> Result<JwkSet, IdentityError> {
        let body = self.fetch_body().await?;
        serde_json::from_slice(&body).map_err(|_| IdentityError::KeysUnavailable)
    }

    /// The key set document, read within the size limit but not yet parsed.
    async fn fetch_body(&self) -> Result<Vec<u8>, IdentityError> {
        let mut response = self
            .client
            .get(self.settings.jwks_url.clone())
            .send()
            .await
            .map_err(|_| IdentityError::KeysUnavailable)?;
        if !response.status().is_success() {
            return Err(IdentityError::KeysUnavailable);
        }
        // Read in bounded pieces rather than whole: a body is only trusted
        // after it has been parsed, and a response of any size at all can be
        // sent by whatever actually answered on that address.
        let mut body: Vec<u8> = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| IdentityError::KeysUnavailable)?
        {
            let total = body
                .len()
                .checked_add(chunk.len())
                .ok_or(IdentityError::KeysUnavailable)?;
            if total > MAXIMUM_JWKS_BYTES {
                return Err(IdentityError::KeysUnavailable);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

/// The usable keys in a key set document. One entry this service cannot read
/// is skipped rather than failing the whole read, so it cannot keep keys that
/// the same document has withdrawn. A key without an identifier can never be
/// selected, and one that cannot build a verifier could never check a
/// signature.
fn usable_authentik_keys(body: &[u8]) -> Result<JwkSet, IdentityError> {
    // Only a JSON object with a `keys` array is a key set document; any other
    // shape is a failed read, which keeps the keys already held.
    let document: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| IdentityError::KeysUnavailable)?;
    let serde_json::Value::Object(mut document) = document else {
        return Err(IdentityError::KeysUnavailable);
    };
    let Some(serde_json::Value::Array(entries)) = document.remove("keys") else {
        return Err(IdentityError::KeysUnavailable);
    };
    let keys = entries
        .into_iter()
        .filter_map(|entry| serde_json::from_value::<Jwk>(entry).ok())
        .filter(|jwk| {
            jwk.common.key_id.is_some()
                && check_rsa_jwk(jwk).is_ok()
                && DecodingKey::from_jwk(jwk).is_ok()
        })
        .collect();
    Ok(JwkSet { keys })
}

impl KeyCache {
    fn lookup(&self, key_id: &str, now: Instant) -> Lookup<'_> {
        let fresh = self
            .fetched_at
            .and_then(|at| at.checked_add(KEY_CACHE_TTL))
            .is_some_and(|expiry| expiry > now);
        if !fresh {
            return Lookup::Stale;
        }
        let Some(set) = self.set.as_ref() else {
            return Lookup::Stale;
        };
        match set.find(key_id) {
            Some(jwk) => Lookup::Found(jwk),
            None => Lookup::Missing {
                may_refetch: self.unknown_key_until.is_none_or(|until| until <= now),
            },
        }
    }
}

enum Lookup<'a> {
    Found(&'a Jwk),
    Missing { may_refetch: bool },
    Stale,
}

/// The gateway's assertion about who a request is for.
#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,
    iat: u64,
    exp: u64,
}

fn check_jwk(jwk: &Jwk) -> Result<(), IdentityError> {
    if jwk.common.key_algorithm != Some(KeyAlgorithm::EdDSA) {
        return Err(IdentityError::Unverifiable);
    }
    // A key the gateway published for encryption is not a key it signs with,
    // and using one for the other is the kind of confusion key metadata exists
    // to prevent. A key that declares no use is left alone: saying nothing is
    // not the same as saying the wrong thing.
    if jwk
        .common
        .public_key_use
        .as_ref()
        .is_some_and(|declared| *declared != PublicKeyUse::Signature)
    {
        return Err(IdentityError::Unverifiable);
    }
    // The curve is checked as well as the algorithm: a set that advertises
    // EdDSA over some other curve is not a key this service can verify, and
    // accepting it would depend on the JWT library refusing it later.
    if !matches!(
        &jwk.algorithm,
        AlgorithmParameters::OctetKeyPair(parameters)
            if parameters.curve == EllipticCurve::Ed25519
    ) {
        return Err(IdentityError::Unverifiable);
    }
    // `key_ops` says the same thing as `use`, more precisely, and an entry may
    // carry it with no `use` at all. A key published only to sign with is not
    // one to verify a signature with, and a set that says so should not have to
    // say it twice to be believed.
    if jwk
        .common
        .key_operations
        .as_ref()
        .is_some_and(|operations| !operations.contains(&KeyOperations::Verify))
    {
        return Err(IdentityError::Unverifiable);
    }
    Ok(())
}

/// Where Authentik publishes its keys, and which token it must have issued.
#[derive(Clone, Debug)]
pub struct AuthentikSettings {
    pub jwks_url: Url,
    pub issuer: String,
    /// What `aud` must contain: this service's address as the gateway names it.
    pub audience: String,
    /// The only client allowed to have exchanged the token, as the outermost
    /// `act.sub`.
    pub actor: String,
}

impl AuthentikSettings {
    /// Refuses settings this image cannot use before a verifier is built.
    pub fn validate(&self) -> Result<(), IngressError> {
        self.keys().validate()?;
        if self.audience.trim().is_empty() {
            return Err(IngressError::AudienceBlank);
        }
        if self.actor.trim().is_empty() {
            return Err(IngressError::ActorBlank);
        }
        Ok(())
    }

    fn keys(&self) -> IdentitySettings {
        IdentitySettings {
            jwks_url: self.jwks_url.clone(),
            issuer: self.issuer.clone(),
        }
    }
}

/// Verifies Authentik access tokens presented as the bearer.
///
/// Keys come through the same bounded, cached, single-flight fetcher as the
/// gateway's, but from Authentik's own key set, and only RS256 over RSA keys
/// verifies here. The two key sets are never mixed: a gateway key cannot sign
/// an Authentik token, and an Authentik key cannot sign a gateway assertion.
///
/// Requests never fetch keys. One background task, started with
/// [`AuthentikVerifier::spawn_refresh`], reads the key set at startup and on a
/// fixed interval; a request only reads the keys already held, so it never
/// waits on Authentik and cannot make anything else wait.
pub struct AuthentikVerifier {
    /// Used only for its bounded, proxy-free, redirect-free key fetch.
    fetcher: IdentityVerifier,
    held: RwLock<Option<HeldKeys>>,
    early_refresh: tokio::sync::Notify,
    /// Normally [`AUTHENTIK_EARLY_REFRESH_INTERVAL`]; shortened only in tests.
    early_refresh_interval: Duration,
    last_early_refresh: std::sync::Mutex<Option<Instant>>,
    /// The service's boot-time clock, which counts time spent suspended, so
    /// held keys age across a suspend just as sessions do.
    /// Replaced only in tests, which move time by hand.
    clock: Arc<dyn ssh_core::clock::Clock>,
    audience: String,
    actor: String,
}

/// The background key refresh; it stops when this is dropped, so it never
/// outlives the service that started it.
pub struct RefreshTask(tokio::task::JoinHandle<()>);

impl Drop for RefreshTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The last key set read successfully, and when.
struct HeldKeys {
    set: JwkSet,
    fetched_at: ssh_core::clock::Millis,
}

/// The claims an Authentik token is admitted on.
#[derive(Debug, Deserialize)]
struct AuthentikClaims {
    sub: String,
    /// Seconds may be fractional; the signature check has already required
    /// a current `exp`.
    exp: f64,
    /// Absent is allowed; present must be a number, so `null` is refused.
    /// Seconds may be fractional.
    #[serde(default, deserialize_with = "present_number")]
    iat: Option<f64>,
    #[serde(deserialize_with = "actor_object")]
    act: Actor,
}

/// Reads `act` only from a JSON object. A derived reader would also accept an
/// array holding the name, which has no `act.sub` member at all.
fn actor_object<'de, D>(deserializer: D) -> Result<Actor, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mut object = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
    match object.remove("sub") {
        Some(serde_json::Value::String(sub)) => Ok(Actor { sub }),
        _ => Err(serde::de::Error::custom("act.sub must be a string")),
    }
}

fn present_number<'de, D>(deserializer: D) -> Result<Option<f64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    f64::deserialize(deserializer).map(Some)
}

/// The outermost actor. Any `act` nested inside it is an earlier hop and is
/// ignored: only the client that performed this exchange is checked.
#[derive(Debug)]
struct Actor {
    sub: String,
}

impl AuthentikVerifier {
    pub fn new(settings: AuthentikSettings) -> Result<Self, IngressError> {
        settings.validate()?;
        Ok(Self {
            fetcher: IdentityVerifier::new(settings.keys())?,
            held: RwLock::new(None),
            early_refresh: tokio::sync::Notify::new(),
            early_refresh_interval: AUTHENTIK_EARLY_REFRESH_INTERVAL,
            last_early_refresh: std::sync::Mutex::new(None),
            clock: Arc::new(
                ssh_core::clock::SystemClock::new().map_err(|_| IngressError::ClockUnavailable)?,
            ),
            audience: settings.audience,
            actor: settings.actor,
        })
    }

    /// Start the only task that reads Authentik's key set: once now, then on
    /// the key cache interval, early when an unknown key ID asks for it, and
    /// with doubling waits after a failure. A failure is logged and never
    /// stops the service; the shared-credential path keeps working.
    pub fn spawn_refresh(self: &Arc<Self>) -> RefreshTask {
        let verifier = Arc::clone(self);
        RefreshTask(tokio::spawn(async move {
            let mut retry = AUTHENTIK_RETRY_INITIAL;
            loop {
                if verifier.refresh_once().await {
                    retry = AUTHENTIK_RETRY_INITIAL;
                    let read_at = Instant::now();
                    tokio::select! {
                        () = tokio::time::sleep(KEY_CACHE_TTL) => {}
                        () = verifier.early_refresh.notified() => {
                            // Early reads stay at least the interval apart from
                            // the last read, however old the signal is.
                            let wait = verifier
                                .early_refresh_interval
                                .saturating_sub(read_at.elapsed());
                            tokio::time::sleep(wait).await;
                        }
                    }
                } else {
                    // While reads fail, only the backoff decides the next try;
                    // unknown key IDs cannot shorten it.
                    let wait = retry;
                    retry = retry.saturating_mul(2).min(AUTHENTIK_RETRY_MAXIMUM);
                    tokio::time::sleep(wait).await;
                }
            }
        }))
    }

    /// Read the key set once and hold exactly its usable keys; report whether
    /// it had any.
    async fn refresh_once(&self) -> bool {
        let read = match self.fetcher.fetch_body().await {
            Ok(body) => usable_authentik_keys(&body),
            Err(why) => Err(why),
        };
        match read {
            Ok(fetched) => {
                // A successful read is authoritative: the held keys become the
                // usable keys it published, even none, so a key Authentik
                // withdraws stops working at once.
                let usable = fetched.keys.len();
                *self.held.write().await = Some(HeldKeys {
                    set: fetched,
                    fetched_at: self.clock.now(),
                });
                if usable == 0 {
                    // Retried with the failure backoff, like an unreadable set.
                    tracing::error!(
                        url = %self.fetcher.settings.jwks_url,
                        "Authentik published no key this service can verify with; Authentik tokens are refused until a read finds one"
                    );
                    return false;
                }
                tracing::info!(keys = usable, "read Authentik's signing keys");
                true
            }
            Err(why) => {
                tracing::error!(
                    %why,
                    url = %self.fetcher.settings.jwks_url,
                    "could not read Authentik's signing keys; keys read in the last ten minutes stay in use, and Authentik tokens are refused after that until a read succeeds"
                );
                false
            }
        }
    }

    /// The held key a token names, without any network access. A key set
    /// older than the maximum age is no longer trusted. An unknown key ID asks
    /// the background task for an early refresh, at most once per interval.
    async fn held_key(&self, key_id: &str) -> Result<Jwk, IdentityError> {
        let found = {
            let held = self.held.read().await;
            // Before the first successful read the task is already reading;
            // an early refresh would only add load.
            let Some(held) = held.as_ref() else {
                return Err(IdentityError::UnknownKey);
            };
            (self.clock.now().saturating_sub(held.fetched_at) <= AUTHENTIK_MAXIMUM_KEY_AGE_MILLIS)
                .then(|| held.set.find(key_id).cloned())
                .flatten()
        };
        if let Some(jwk) = found {
            return Ok(jwk);
        }
        let mut last = self
            .last_early_refresh
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.is_none_or(|at| at.elapsed() >= self.early_refresh_interval) {
            *last = Some(Instant::now());
            self.early_refresh.notify_one();
        }
        Err(IdentityError::UnknownKey)
    }

    /// Reads a token and returns the principal it names.
    pub async fn verify(&self, token: &str) -> Result<PrincipalId, IdentityError> {
        let header = decode_header(token).map_err(|_| IdentityError::Unverifiable)?;
        if header.alg != Algorithm::RS256 {
            return Err(IdentityError::Unverifiable);
        }
        let key_id = header.kid.ok_or(IdentityError::Unverifiable)?;
        let jwk = self.held_key(&key_id).await?;
        check_rsa_jwk(&jwk)?;
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| IdentityError::Unverifiable)?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.fetcher.settings.issuer.as_str()]);
        validation.set_audience(&[self.audience.as_str()]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.validate_nbf = true;
        validation.leeway = CLOCK_SKEW;
        let claims = decode::<AuthentikClaims>(token, &key, &validation)
            .map_err(|_| IdentityError::Unverifiable)?
            .claims;
        check_authentik_claims(&claims, &self.actor, unix_now()?)?;
        PrincipalId::parse(&claims.sub).map_err(|_| IdentityError::Unverifiable)
    }
}

fn check_authentik_claims(
    claims: &AuthentikClaims,
    actor: &str,
    now: u64,
) -> Result<(), IdentityError> {
    if claims.act.sub != actor {
        return Err(IdentityError::Unverifiable);
    }
    // `iat` is optional here, since `exp` alone bounds the token; when it is
    // present it gets the same sanity checks as a gateway assertion.
    if let Some(issued_at) = claims.iat {
        // Times in seconds since 1970 stay far below 2^53, so they convert
        // to `f64` exactly. `now` is whole seconds, so the issue time is
        // compared with it at the same precision.
        #[allow(clippy::cast_precision_loss)]
        let latest = now.saturating_add(CLOCK_SKEW) as f64;
        if !issued_at.is_finite() || issued_at.floor() > latest || claims.exp <= issued_at {
            return Err(IdentityError::Unverifiable);
        }
    }
    Ok(())
}

/// Only an RSA key published for RS256 signatures, of at least 2048 bits.
fn check_rsa_jwk(jwk: &Jwk) -> Result<(), IdentityError> {
    if jwk.common.key_algorithm != Some(KeyAlgorithm::RS256) {
        return Err(IdentityError::Unverifiable);
    }
    if jwk
        .common
        .public_key_use
        .as_ref()
        .is_some_and(|declared| *declared != PublicKeyUse::Signature)
    {
        return Err(IdentityError::Unverifiable);
    }
    if jwk
        .common
        .key_operations
        .as_ref()
        .is_some_and(|operations| !operations.contains(&KeyOperations::Verify))
    {
        return Err(IdentityError::Unverifiable);
    }
    let AlgorithmParameters::RSA(parameters) = &jwk.algorithm else {
        return Err(IdentityError::Unverifiable);
    };
    let modulus = URL_SAFE_NO_PAD
        .decode(&parameters.n)
        .map_err(|_| IdentityError::Unverifiable)?;
    if modulus_bits(&modulus) < MINIMUM_RSA_MODULUS_BITS {
        return Err(IdentityError::Unverifiable);
    }
    Ok(())
}

/// Length of a big-endian unsigned integer in bits, ignoring leading zeros.
fn modulus_bits(modulus: &[u8]) -> usize {
    let Some(start) = modulus.iter().position(|byte| *byte != 0) else {
        return 0;
    };
    let Some((first, rest)) = modulus.get(start..).and_then(<[u8]>::split_first) else {
        return 0;
    };
    rest.len()
        .saturating_mul(8)
        .saturating_add(8_usize.saturating_sub(first.leading_zeros() as usize))
}

fn unix_now() -> Result<u64, IdentityError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs())
        .map_err(|_| IdentityError::Unverifiable)
}

/// The service cannot start with the ingress it was given.
#[derive(Debug, thiserror::Error)]
pub enum IngressError {
    #[error("the credential must be at least {minimum} bytes")]
    BearerTooShort { minimum: usize },
    #[error("the credential must contain only visible ASCII")]
    BearerNotHeaderSafe,
    #[error("the current and previous credentials must differ")]
    BearersIdentical,
    #[error("MCP, operator, and evaluator surfaces must use different credentials")]
    BearersSharedAcrossSurfaces,
    #[error("the identity issuer must not be blank")]
    IssuerBlank,
    #[error("the identity key set must use http or https")]
    JwksNotHttp,
    #[error("the identity key set URL must have a host and no credentials, query, or fragment")]
    JwksUrlUnusable,
    #[error("the identity key fetcher could not be built")]
    HttpClient,
    #[error("the Authentik audience must not be blank")]
    AudienceBlank,
    #[error("the Authentik actor must not be blank")]
    ActorBlank,
    #[error("the boot clock could not be read, so held Authentik keys cannot age")]
    ClockUnavailable,
}

/// A request did not carry an identity this service could verify.
#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum IdentityError {
    #[error("the identity assertion did not verify")]
    Unverifiable,
    #[error("the identity assertion names a key its issuer does not publish")]
    UnknownKey,
    #[error("the issuer's signing keys could not be read")]
    KeysUnavailable,
}

/// What the ingress layer needs to admit a request.
#[derive(Clone)]
pub struct Ingress {
    bearers: Arc<SharedBearer>,
    identity: IdentitySource,
}

#[derive(Clone)]
enum IdentitySource {
    /// Only gateway mode can hold an Authentik verifier; standalone's
    /// principal is fixed by configuration.
    Gateway {
        verifier: Arc<IdentityVerifier>,
        authentik: Option<Arc<AuthentikVerifier>>,
    },
    Standalone(PrincipalId),
}

impl Ingress {
    #[must_use]
    pub const fn new(bearers: Arc<SharedBearer>, verifier: Arc<IdentityVerifier>) -> Self {
        Self::gateway(bearers, verifier, None)
    }

    /// Gateway mode that also admits Authentik tokens as the bearer, when given.
    #[must_use]
    pub const fn gateway(
        bearers: Arc<SharedBearer>,
        verifier: Arc<IdentityVerifier>,
        authentik: Option<Arc<AuthentikVerifier>>,
    ) -> Self {
        Self {
            bearers,
            identity: IdentitySource::Gateway {
                verifier,
                authentik,
            },
        }
    }

    #[must_use]
    pub const fn standalone(bearers: Arc<SharedBearer>, principal: PrincipalId) -> Self {
        Self {
            bearers,
            identity: IdentitySource::Standalone(principal),
        }
    }
}

/// Authenticates the MCP caller using the explicitly configured identity mode.
///
/// On success the principal is placed in the request's extensions, which is
/// where the MCP surface reads it from. Nothing downstream accepts a principal
/// from any other source, so a request that gets past this layer without one
/// is refused rather than served as nobody.
pub async fn require_mcp(
    State(ingress): State<Ingress>,
    mut request: Request,
    next: Next,
) -> Response {
    // MCP clients use a non-browser HTTP transport in both supported modes.
    if request.headers().contains_key(header::ORIGIN) {
        // Keep the response generic; the operator gets the reason in the log.
        tracing::warn!("refused a request carrying Origin; no browser is a legitimate caller");
        return unauthorized();
    }
    // Every refusal says in the log which check refused it, and none of them
    // say so on the wire. A wrong credential during a rotation and a gateway
    // that cannot be reached are the same answer to a caller and completely
    // different problems for whoever is on call; the log is where that
    // difference belongs. No credential is logged, only which check it failed.
    let Some(presented) = bearer(request.headers()) else {
        tracing::warn!("refused a request with no usable Authorization: Bearer header");
        return unauthorized();
    };
    if !ingress.bearers.accepts(presented.as_bytes()) {
        let IdentitySource::Gateway {
            authentik: Some(authentik),
            ..
        } = &ingress.identity
        else {
            tracing::warn!("refused a request presenting a bearer that is not configured");
            return unauthorized();
        };
        // One identity per request: a token naming its caller beside a
        // gateway assertion naming another leaves no single answer. This is
        // also what a gateway with a stale shared bearer looks like.
        if request.headers().contains_key(IDENTITY_HEADER) {
            tracing::warn!(
                "refused a request whose bearer is not configured and which also carries an identity assertion"
            );
            return unauthorized();
        }
        let principal = match authentik.verify(presented).await {
            Ok(principal) => principal,
            Err(why) => {
                tracing::warn!(%why, "refused a request whose bearer is neither configured nor a valid token from Authentik's key set");
                return unauthorized();
            }
        };
        request
            .extensions_mut()
            .insert(AuthenticatedPrincipal::new(principal));
        return next.run(request).await;
    }
    let principal = match &ingress.identity {
        IdentitySource::Standalone(principal) => {
            if request.headers().contains_key(IDENTITY_HEADER) {
                return unauthorized();
            }
            principal.clone()
        }
        IdentitySource::Gateway { verifier, .. } => {
            let Some(assertion) = single_header(request.headers(), IDENTITY_HEADER) else {
                tracing::warn!("refused a request with no single identity assertion");
                return unauthorized();
            };
            match verifier.verify(assertion).await {
                Ok(principal) => principal,
                Err(why) => {
                    tracing::warn!(%why, "refused a request whose identity did not verify");
                    return unauthorized();
                }
            }
        }
    };
    request
        .extensions_mut()
        .insert(AuthenticatedPrincipal::new(principal));
    next.run(request).await
}

/// The bearer from an `Authorization` header, if there is exactly one.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = single_header(headers, header::AUTHORIZATION.as_str())?;
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
        return None;
    }
    if token.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return None;
    }
    Some(token)
}

/// A header's value, or nothing if it was sent more than once.
///
/// A repeated header is ambiguous: this layer and something in front of it can
/// read different values, which is how a check gets passed with one value and
/// acted on with another.
fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

fn unauthorized() -> Response {
    let mut response = refuse(StatusCode::UNAUTHORIZED, "MCP authentication is required");
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        header::HeaderValue::from_static("Bearer"),
    );
    response
}

/// One shape of refusal, saying nothing about which check failed.
fn refuse(status: StatusCode, message: &'static str) -> Response {
    (status, axum::Json(serde_json::json!({ "error": message }))).into_response()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use axum::routing::get;
    use jsonwebtoken::{EncodingKey, Header};
    use serde::Serialize;
    use tower::ServiceExt as _;

    /// The Ed25519 key from RFC 8037 § A, as PKCS#8 and as the JWK the gateway
    /// would publish for it. Fixed rather than generated so the test needs no
    /// key generation and the two halves cannot drift apart.
    const SIGNING_KEY_PKCS8: [u8; 48] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20, 0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
        0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c,
        0xae, 0x7f, 0x60,
    ];
    const PUBLIC_KEY_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    const KEY_ID: &str = "gateway-1";
    const ISSUER: &str = "https://gateway.example";
    const BEARER: &str = "0123456789abcdef0123456789abcdef";

    #[derive(Serialize)]
    struct TestClaims {
        sub: String,
        iss: String,
        aud: String,
        iat: u64,
        exp: u64,
    }

    /// A key set whose entry declares only the given operations, and no `use`.
    fn keys_published_only_for(key_id: &str, operations: &[&str]) -> String {
        serde_json::json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "key_ops": operations,
                "alg": "EdDSA",
                "kid": key_id,
                "x": PUBLIC_KEY_X,
            }]
        })
        .to_string()
    }

    fn jwks_body(key_id: &str) -> String {
        keys_published_for(key_id, "sig")
    }

    fn keys_published_for(key_id: &str, declared_use: &str) -> String {
        serde_json::json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "use": declared_use,
                "alg": "EdDSA",
                "kid": key_id,
                "x": PUBLIC_KEY_X,
            }]
        })
        .to_string()
    }

    /// Serves a key set on loopback and counts how often it was asked for, so
    /// a test can say what the gateway would have seen.
    async fn serve_counted_keys(body: String) -> (Url, Arc<std::sync::atomic::AtomicUsize>) {
        let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&fetches);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/.well-known/jwks.json",
            get(move || {
                let body = body.clone();
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    body
                }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (
            Url::parse(&format!("http://{address}/.well-known/jwks.json")).unwrap(),
            fetches,
        )
    }

    /// Serves a key set on loopback, the way the gateway does.
    async fn serve_keys(body: String) -> Url {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/.well-known/jwks.json",
            get(move || {
                let body = body.clone();
                async move { body }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Url::parse(&format!("http://{address}/.well-known/jwks.json")).unwrap()
    }

    fn token(subject: &str, issuer: &str, audience: &str, iat: u64, exp: u64) -> String {
        token_naming(KEY_ID, subject, issuer, audience, iat, exp)
    }

    fn token_naming(
        key_id: &str,
        subject: &str,
        issuer: &str,
        audience: &str,
        iat: u64,
        exp: u64,
    ) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(key_id.to_owned());
        jsonwebtoken::encode(
            &header,
            &TestClaims {
                sub: subject.to_owned(),
                iss: issuer.to_owned(),
                aud: audience.to_owned(),
                iat,
                exp,
            },
            &EncodingKey::from_ed_der(&SIGNING_KEY_PKCS8),
        )
        .unwrap()
    }

    fn now() -> u64 {
        unix_now().unwrap()
    }

    async fn ingress_over(jwks: Url) -> Ingress {
        Ingress::new(
            Arc::new(SharedBearer::new(BEARER.to_owned(), None).unwrap()),
            Arc::new(
                IdentityVerifier::new(IdentitySettings {
                    jwks_url: jwks,
                    issuer: ISSUER.to_owned(),
                })
                .unwrap(),
            ),
        )
    }

    /// Echoes back the principal the layer admitted, so a test can tell "the
    /// request was served" from "the request was served as the right caller".
    async fn admitted(principal: Option<axum::Extension<AuthenticatedPrincipal>>) -> String {
        principal.map_or_else(
            || "nobody".to_owned(),
            |axum::Extension(principal)| principal.get().as_str().to_owned(),
        )
    }

    async fn app(ingress: Ingress) -> Router {
        Router::new()
            .route("/", get(admitted))
            .layer(axum::middleware::from_fn_with_state(
                ingress.clone(),
                require_mcp,
            ))
            .with_state(())
    }

    fn request(headers: Vec<(&'static str, String)>) -> HttpRequest<Body> {
        let mut builder = HttpRequest::builder().uri("/");
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        builder.body(Body::empty()).unwrap()
    }

    /// Everything a caller can see of an answer. Refusals are compared whole,
    /// because "indistinguishable" is a claim about what the caller receives,
    /// not about a status code.
    #[derive(Debug, PartialEq, Eq)]
    struct Answer {
        status: StatusCode,
        headers: Vec<(String, String)>,
        body: String,
    }

    async fn call(ingress: &Ingress, headers: Vec<(&'static str, String)>) -> Answer {
        let response = app(ingress.clone())
            .await
            .oneshot(request(headers))
            .await
            .unwrap();
        let status = response.status();
        let mut headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        headers.sort();
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        Answer {
            status,
            headers,
            body: String::from_utf8_lossy(&body).into_owned(),
        }
    }

    #[tokio::test]
    async fn standalone_bearer_maps_only_to_the_configured_principal() {
        let ingress = Ingress::standalone(
            Arc::new(SharedBearer::new(BEARER.to_owned(), None).unwrap()),
            PrincipalId::parse("personal-client").unwrap(),
        );
        let authorized = vec![("authorization", format!("Bearer {BEARER}"))];
        let answer = call(&ingress, authorized.clone()).await;
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(answer.body, "personal-client");
        for headers in [
            vec![],
            vec![("authorization", "Bearer wrong".to_owned())],
            vec![
                ("authorization", format!("Bearer {BEARER}")),
                ("authorization", format!("Bearer {BEARER}")),
            ],
            [
                authorized.clone(),
                vec![(IDENTITY_HEADER, "forged-principal".to_owned())],
            ]
            .concat(),
            [authorized, vec![("origin", "http://localhost".to_owned())]].concat(),
        ] {
            assert_eq!(
                call(&ingress, headers).await.status,
                StatusCode::UNAUTHORIZED
            );
        }
    }

    /// The property the layer exists for: a request the gateway signed for a
    /// principal is served *as that principal*, and nothing downstream has to
    /// trust a header for it.
    #[tokio::test]
    async fn a_signed_request_is_served_as_the_principal_it_names() {
        let ingress = ingress_over(serve_keys(jwks_body(KEY_ID)).await).await;
        let now = now();
        let answer = call(
            &ingress,
            vec![
                ("authorization", format!("Bearer {BEARER}")),
                (
                    IDENTITY_HEADER,
                    token("agent-clawde", ISSUER, AUDIENCE, now, now + 60),
                ),
            ],
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(answer.body, "agent-clawde");
    }

    /// Each of these is a different way of not being the gateway, and every one
    /// of them must produce the same refusal.
    #[tokio::test]
    async fn nothing_short_of_a_signed_gateway_request_is_admitted() {
        let ingress = ingress_over(serve_keys(jwks_body(KEY_ID)).await).await;
        let now = now();
        let good = token("agent-clawde", ISSUER, AUDIENCE, now, now + 60);

        let cases: Vec<(&str, Vec<(&'static str, String)>)> = vec![
            ("nothing at all", vec![]),
            (
                "a valid identity but no bearer",
                vec![(IDENTITY_HEADER, good.clone())],
            ),
            (
                "the wrong bearer",
                vec![
                    (
                        "authorization",
                        "Bearer ffffffffffffffffffffffffffffffff".to_owned(),
                    ),
                    (IDENTITY_HEADER, good.clone()),
                ],
            ),
            (
                "a bearer but no identity",
                vec![("authorization", format!("Bearer {BEARER}"))],
            ),
            (
                "an identity signed for another service",
                vec![
                    ("authorization", format!("Bearer {BEARER}")),
                    (
                        IDENTITY_HEADER,
                        token("agent-clawde", ISSUER, "some-other-service", now, now + 60),
                    ),
                ],
            ),
            (
                "an identity from another issuer",
                vec![
                    ("authorization", format!("Bearer {BEARER}")),
                    (
                        IDENTITY_HEADER,
                        token(
                            "agent-clawde",
                            "https://impostor.invalid",
                            AUDIENCE,
                            now,
                            now + 60,
                        ),
                    ),
                ],
            ),
            (
                "an expired identity",
                vec![
                    ("authorization", format!("Bearer {BEARER}")),
                    (
                        IDENTITY_HEADER,
                        token("agent-clawde", ISSUER, AUDIENCE, now - 600, now - 300),
                    ),
                ],
            ),
            (
                "an unsigned identity",
                vec![
                    ("authorization", format!("Bearer {BEARER}")),
                    (
                        IDENTITY_HEADER,
                        "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZ2VudC1jbGF3ZGUifQ.".to_owned(),
                    ),
                ],
            ),
        ];

        // Compared whole and against each other, not just against a status: a
        // refusal that named which check failed would still be a 401, and the
        // point of one answer is that a caller cannot tell which part of its
        // request to change next.
        let mut answers: Vec<(&str, Answer)> = Vec::new();
        for (what, headers) in cases {
            let answer = call(&ingress, headers).await;
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "admitted {what}");
            answers.push((what, answer));
        }
        let mut answers = answers.iter();
        let (first_case, first) = answers.next().expect("the case list is not empty");
        for (what, answer) in answers {
            assert_eq!(answer, first, "{what} is distinguishable from {first_case}");
        }
    }

    /// A token signed by a key the gateway does not publish must not be
    /// admitted, even though it is a structurally perfect assertion.
    #[tokio::test]
    async fn an_identity_signed_by_an_unpublished_key_is_refused() {
        let ingress = ingress_over(serve_keys(jwks_body("some-other-key")).await).await;
        let now = now();
        let answer = call(
            &ingress,
            vec![
                ("authorization", format!("Bearer {BEARER}")),
                (
                    IDENTITY_HEADER,
                    token("agent-clawde", ISSUER, AUDIENCE, now, now + 60),
                ),
            ],
        )
        .await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    }

    /// A key the gateway publishes for encryption is not one it signs with.
    /// Verifying a signature against it would be exactly the key confusion the
    /// `use` field exists to prevent, and the signature itself would verify —
    /// this is the same key material wearing the wrong label.
    #[tokio::test]
    async fn a_key_published_for_encryption_does_not_verify_signatures() {
        let now = now();
        // Both ways a key set says a key is not for verifying signatures: the
        // older `use`, and `key_ops`, which an entry may carry on its own — so
        // a set that says only the latter is not silently accepted.
        for published in [
            keys_published_for(KEY_ID, "enc"),
            keys_published_only_for(KEY_ID, &["sign"]),
        ] {
            let ingress = ingress_over(serve_keys(published).await).await;
            let answer = call(
                &ingress,
                vec![
                    ("authorization", format!("Bearer {BEARER}")),
                    (
                        IDENTITY_HEADER,
                        token("agent-clawde", ISSUER, AUDIENCE, now, now + 60),
                    ),
                ],
            )
            .await;
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        }
    }

    /// A cooldown that only takes effect after a fetch finishes is no cooldown
    /// at all under load: every request in a burst reads the cache before any
    /// of them has written a result, so all of them go. A caller holding the
    /// bearer could then turn one burst here into the same burst against the
    /// gateway, by naming a key that does not exist.
    #[tokio::test]
    async fn a_burst_naming_an_unknown_key_asks_the_gateway_once() {
        let (jwks, fetches) = serve_counted_keys(jwks_body("some-other-key")).await;
        let ingress = ingress_over(jwks).await;
        let now = now();
        let assertion = token("agent-clawde", ISSUER, AUDIENCE, now, now + 60);

        let mut burst = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let ingress = ingress.clone();
            let assertion = assertion.clone();
            burst.spawn(async move {
                call(
                    &ingress,
                    vec![
                        ("authorization", format!("Bearer {BEARER}")),
                        (IDENTITY_HEADER, assertion),
                    ],
                )
                .await
                .status
            });
        }
        while let Some(refused) = burst.join_next().await {
            assert_eq!(refused.unwrap(), StatusCode::UNAUTHORIZED);
        }

        assert_eq!(
            fetches.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a burst naming one unknown key was passed on to the gateway more than once"
        );
    }

    /// A key set that cannot answer is a reason not to ask it again yet, the
    /// same as one that answered without the key. Otherwise a gateway having a
    /// bad minute is asked once per request by everything queued behind it,
    /// which is when it can least afford the traffic.
    #[tokio::test]
    async fn a_key_set_that_cannot_answer_is_not_asked_again_immediately() {
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&attempts);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/.well-known/jwks.json",
            get(move || {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    (StatusCode::INTERNAL_SERVER_ERROR, "no")
                }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let ingress =
            ingress_over(Url::parse(&format!("http://{address}/.well-known/jwks.json")).unwrap())
                .await;

        let now = now();
        let assertion = token("agent-clawde", ISSUER, AUDIENCE, now, now + 60);
        for _ in 0..8 {
            let answer = call(
                &ingress,
                vec![
                    ("authorization", format!("Bearer {BEARER}")),
                    (IDENTITY_HEADER, assertion.clone()),
                ],
            )
            .await;
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        }

        assert_eq!(
            attempts.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a key set that had already failed was asked again for every request"
        );
    }

    /// A gateway that has gone down does not invalidate the keys it published
    /// before it went down. Refusing work this service can still verify would
    /// also hand a caller a lever: name one key that does not exist, and
    /// everybody else's assertions stop working for as long as the outage
    /// lasts.
    #[tokio::test]
    async fn keys_already_held_keep_working_while_the_gateway_is_down() {
        let answering = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let serving = Arc::clone(&answering);
        let body = jwks_body(KEY_ID);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/.well-known/jwks.json",
            get(move || {
                let body = body.clone();
                let serving = Arc::clone(&serving);
                async move {
                    if serving.load(std::sync::atomic::Ordering::SeqCst) {
                        (StatusCode::OK, body)
                    } else {
                        (StatusCode::INTERNAL_SERVER_ERROR, "no".to_owned())
                    }
                }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let ingress =
            ingress_over(Url::parse(&format!("http://{address}/.well-known/jwks.json")).unwrap())
                .await;

        let now = now();
        let good = |assertion: String| {
            vec![
                ("authorization", format!("Bearer {BEARER}")),
                (IDENTITY_HEADER, assertion),
            ]
        };
        let assertion = token("agent-clawde", ISSUER, AUDIENCE, now, now + 60);

        // The key set is read once and held.
        assert_eq!(
            call(&ingress, good(assertion.clone())).await.status,
            StatusCode::OK
        );

        // The gateway goes down, and somebody names a key that does not exist,
        // which is what puts the fetch path into its cooldown.
        answering.store(false, std::sync::atomic::Ordering::SeqCst);
        let unknown = token_naming(
            "no-such-key",
            "agent-clawde",
            ISSUER,
            AUDIENCE,
            now,
            now + 60,
        );
        assert_eq!(
            call(&ingress, good(unknown)).await.status,
            StatusCode::UNAUTHORIZED
        );

        // Work this service can still verify is still verified.
        let answer = call(&ingress, good(assertion)).await;
        assert_eq!(
            answer.status,
            StatusCode::OK,
            "a held key stopped working because the gateway was unreachable"
        );
        assert_eq!(answer.body, "agent-clawde");
    }

    /// A browser cannot be a legitimate caller, so carrying an `Origin` at all
    /// is disqualifying — this is what closes DNS rebinding.
    #[tokio::test]
    async fn a_request_that_looks_like_a_browsers_is_refused() {
        let ingress = ingress_over(serve_keys(jwks_body(KEY_ID)).await).await;
        let now = now();
        let answer = call(
            &ingress,
            vec![
                ("origin", "https://evil.example".to_owned()),
                ("authorization", format!("Bearer {BEARER}")),
                (
                    IDENTITY_HEADER,
                    token("agent-clawde", ISSUER, AUDIENCE, now, now + 60),
                ),
            ],
        )
        .await;
        // Refused exactly as anything else that is not the gateway: a caller
        // learns that it was refused, not which check refused it.
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        assert_eq!(answer, call(&ingress, vec![]).await);
    }

    /// Rotation is the reason there are two bearers: both work while the
    /// gateway is picking the new one up.
    #[test]
    fn both_bearers_are_accepted_while_one_is_being_retired() {
        let previous = "fedcba9876543210fedcba9876543210";
        let bearers = SharedBearer::new(BEARER.to_owned(), Some(previous.to_owned())).unwrap();
        assert!(bearers.accepts(BEARER.as_bytes()));
        assert!(bearers.accepts(previous.as_bytes()));
        assert!(!bearers.accepts(b"neither-of-those-two-values-here"));
        // A prefix of an accepted value must not be accepted; length is part of
        // the comparison, not something checked separately.
        let prefix: Vec<u8> = BEARER.bytes().take(16).collect();
        assert!(!bearers.accepts(&prefix));
    }

    /// A credential that is obviously not generated, and a rotation pair that
    /// rotates to itself, are configuration mistakes worth refusing to start
    /// over.
    #[test]
    fn unusable_bearer_configuration_is_refused_at_startup() {
        assert!(matches!(
            SharedBearer::new("short".to_owned(), None),
            Err(IngressError::BearerTooShort { .. })
        ));
        assert!(matches!(
            SharedBearer::new(format!("{BEARER} with space"), None),
            Err(IngressError::BearerNotHeaderSafe)
        ));
        // Long enough and no whitespace, yet impossible to present: a header
        // this service reads carries visible ASCII and nothing else.
        assert!(matches!(
            SharedBearer::new(format!("{BEARER}{}", '\u{7f}'), None),
            Err(IngressError::BearerNotHeaderSafe)
        ));
        assert!(matches!(
            SharedBearer::new(BEARER.to_owned(), Some(BEARER.to_owned())),
            Err(IngressError::BearersIdentical)
        ));
    }

    /// A key set URL this image cannot fetch would start the service and fail
    /// every request; it is refused while the reason is still obvious.
    #[test]
    fn an_unusable_key_set_url_is_refused_at_startup() {
        let settings = |url: &str| IdentitySettings {
            jwks_url: Url::parse(url).unwrap(),
            issuer: ISSUER.to_owned(),
        };
        assert!(matches!(
            IdentityVerifier::new(settings("ftp://gateway.invalid/jwks.json")),
            Err(IngressError::JwksNotHttp)
        ));
        // Both halves of userinfo, because a URL carrying a password and no
        // user name is still a URL with a credential in it.
        for with_credentials in [
            "http://user@gateway.invalid/jwks.json",
            "http://:secret@gateway.invalid/jwks.json",
            "http://user:secret@gateway.invalid/jwks.json",
        ] {
            assert!(
                matches!(
                    IdentityVerifier::new(settings(with_credentials)),
                    Err(IngressError::JwksUrlUnusable)
                ),
                "accepted {with_credentials}"
            );
        }
        assert!(
            IdentityVerifier::new(settings("http://mcp-gateway:8080/.well-known/jwks.json"))
                .is_ok()
        );
    }

    // --- Authentik tokens -------------------------------------------------

    const AUTHENTIK_ISSUER: &str = "https://auth.example/application/o/tyk-upstream-ssh/";
    const AUTHENTIK_AUDIENCE: &str = "http://mcp-ssh:8080/mcp";
    const AUTHENTIK_ACTOR: &str = "tyk-exchange";
    const AUTHENTIK_KEY_ID: &str = "authentik-1";

    /// Generated per test run rather than committed: no key material in the
    /// repository, even a throwaway one.
    static AUTHENTIK_KEY: std::sync::LazyLock<(Vec<u8>, String)> = std::sync::LazyLock::new(|| {
        use ::rsa::pkcs1::EncodeRsaPrivateKey as _;
        use russh::keys::ssh_key::private::RsaKeypair;
        let keypair = RsaKeypair::random(&mut rand::rng(), 2048).unwrap();
        let private = ::rsa::RsaPrivateKey::try_from(&keypair).unwrap();
        let der = private.to_pkcs1_der().unwrap().as_bytes().to_vec();
        let jwks = rsa_jwks(
            keypair.public().n().as_positive_bytes().unwrap(),
            "sig",
            "RS256",
        );
        (der, jwks)
    });

    fn rsa_jwks(modulus: &[u8], declared_use: &str, algorithm: &str) -> String {
        serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "use": declared_use,
                "alg": algorithm,
                "kid": AUTHENTIK_KEY_ID,
                "n": URL_SAFE_NO_PAD.encode(modulus),
                "e": "AQAB",
            }]
        })
        .to_string()
    }

    #[test]
    fn a_fractional_issue_time_is_checked_like_any_other() {
        let claims = |iat: f64| AuthentikClaims {
            sub: "someone".into(),
            exp: 1_240.5,
            iat: Some(iat),
            act: Actor {
                sub: AUTHENTIK_ACTOR.into(),
            },
        };
        assert!(check_authentik_claims(&claims(999.5), AUTHENTIK_ACTOR, 1_000).is_ok());
        // Compared at the whole-second precision of the clock, so within the
        // 30-second allowance.
        assert!(check_authentik_claims(&claims(1_030.5), AUTHENTIK_ACTOR, 1_000).is_ok());
        // Later than the 30-second clock allowance.
        assert!(check_authentik_claims(&claims(1_031.5), AUTHENTIK_ACTOR, 1_000).is_err());
        assert!(check_authentik_claims(&claims(f64::NAN), AUTHENTIK_ACTOR, 1_000).is_err());
    }

    fn authentik_claims(now: u64) -> serde_json::Value {
        serde_json::json!({
            "iss": AUTHENTIK_ISSUER,
            "sub": "agent-clawde",
            "aud": AUTHENTIK_AUDIENCE,
            "iat": now,
            "exp": now.saturating_add(240),
            "act": { "sub": AUTHENTIK_ACTOR },
        })
    }

    /// Sets a claim by path, creating only the last key.
    fn put(claims: &mut serde_json::Value, path: &[&str], value: serde_json::Value) {
        let (last, parents) = path.split_last().unwrap();
        let mut node = claims;
        for key in parents {
            node = node.get_mut(*key).unwrap();
        }
        node.as_object_mut()
            .unwrap()
            .insert((*last).to_owned(), value);
    }

    fn authentik_token(claims: &serde_json::Value) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(AUTHENTIK_KEY_ID.to_owned());
        jsonwebtoken::encode(
            &header,
            claims,
            &EncodingKey::from_rsa_der(&AUTHENTIK_KEY.0),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn each_key_set_read_replaces_the_held_keys_with_its_usable_keys() {
        let published = Arc::new(std::sync::Mutex::new(AUTHENTIK_KEY.1.clone()));
        let serving = Arc::clone(&published);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/.well-known/jwks.json",
            get(move || {
                let body = serving.lock().unwrap().clone();
                async move { body }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let verifier = authentik_verifier(
            Url::parse(&format!("http://{address}/.well-known/jwks.json")).unwrap(),
        );
        let publish = |body: String| *published.lock().unwrap() = body;
        // The same key ID with an exponent that cannot be decoded.
        let mut bad_exponent: serde_json::Value = serde_json::from_str(&AUTHENTIK_KEY.1).unwrap();
        put(
            bad_exponent
                .get_mut("keys")
                .and_then(|keys| keys.get_mut(0))
                .unwrap(),
            &["e"],
            serde_json::json!("!"),
        );

        assert!(verifier.refresh_once().await);
        assert!(verifier.held_key(AUTHENTIK_KEY_ID).await.is_ok());
        publish(bad_exponent.to_string());
        assert!(!verifier.refresh_once().await);
        assert!(verifier.held_key(AUTHENTIK_KEY_ID).await.is_err());
        publish(AUTHENTIK_KEY.1.clone());
        assert!(verifier.refresh_once().await);
        assert!(verifier.held_key(AUTHENTIK_KEY_ID).await.is_ok());
        // An entry this service cannot read beside a usable key: the usable key
        // is held, and the unreadable entry does not fail the whole read.
        let mut with_unreadable: serde_json::Value =
            serde_json::from_str(&AUTHENTIK_KEY.1).unwrap();
        with_unreadable
            .get_mut("keys")
            .and_then(serde_json::Value::as_array_mut)
            .unwrap()
            .insert(0, serde_json::json!({ "kty": 5 }));
        publish(with_unreadable.to_string());
        assert!(verifier.refresh_once().await);
        assert!(verifier.held_key(AUTHENTIK_KEY_ID).await.is_ok());
        // Every key withdrawn.
        publish(r#"{"keys":[]}"#.to_owned());
        assert!(!verifier.refresh_once().await);
        assert!(verifier.held_key(AUTHENTIK_KEY_ID).await.is_err());
        // A top-level array is not a key set document, so the keys held from
        // the read before it stay in use.
        publish(AUTHENTIK_KEY.1.clone());
        assert!(verifier.refresh_once().await);
        publish("[[]]".to_owned());
        assert!(!verifier.refresh_once().await);
        assert!(verifier.held_key(AUTHENTIK_KEY_ID).await.is_ok());
    }

    #[tokio::test]
    async fn held_keys_stop_working_ten_minutes_into_a_key_set_outage() {
        let published = Arc::new(std::sync::Mutex::new(AUTHENTIK_KEY.1.clone()));
        let serving = Arc::clone(&published);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/.well-known/jwks.json",
            get(move || {
                let body = serving.lock().unwrap().clone();
                async move { body }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let clock = Arc::new(ssh_core::clock::TestClock::at(1_000));
        let mut verifier = authentik_verifier(
            Url::parse(&format!("http://{address}/.well-known/jwks.json")).unwrap(),
        );
        Arc::get_mut(&mut verifier).unwrap().clock =
            Arc::clone(&clock) as Arc<dyn ssh_core::clock::Clock>;

        assert!(verifier.refresh_once().await);
        // From here every read fails.
        *published.lock().unwrap() = "not a key set".to_owned();
        assert!(!verifier.refresh_once().await);
        clock.advance(AUTHENTIK_MAXIMUM_KEY_AGE_MILLIS);
        assert!(
            verifier.held_key(AUTHENTIK_KEY_ID).await.is_ok(),
            "keys read exactly ten minutes ago are still trusted"
        );
        clock.advance(1);
        assert!(!verifier.refresh_once().await);
        assert!(
            verifier.held_key(AUTHENTIK_KEY_ID).await.is_err(),
            "keys read more than ten minutes ago are not trusted"
        );
    }

    fn authentik_verifier(jwks: Url) -> Arc<AuthentikVerifier> {
        Arc::new(
            AuthentikVerifier::new(AuthentikSettings {
                jwks_url: jwks,
                issuer: AUTHENTIK_ISSUER.to_owned(),
                audience: AUTHENTIK_AUDIENCE.to_owned(),
                actor: AUTHENTIK_ACTOR.to_owned(),
            })
            .unwrap(),
        )
    }

    /// A gateway ingress whose Authentik verifier has read its keys once,
    /// directly rather than through the background task.
    async fn authentik_ingress(authentik_keys: Url) -> Ingress {
        let verifier = authentik_verifier(authentik_keys);
        verifier.refresh_once().await;
        authentik_ingress_with(verifier).await
    }

    async fn authentik_ingress_with(verifier: Arc<AuthentikVerifier>) -> Ingress {
        Ingress::gateway(
            Arc::new(SharedBearer::new(BEARER.to_owned(), None).unwrap()),
            Arc::new(
                IdentityVerifier::new(IdentitySettings {
                    jwks_url: serve_keys(jwks_body(KEY_ID)).await,
                    issuer: ISSUER.to_owned(),
                })
                .unwrap(),
            ),
            Some(verifier),
        )
    }

    /// A gateway-mode ingress that also admits Authentik tokens, and a count
    /// of how often Authentik's key set was read.
    async fn ingress_with_authentik() -> (Ingress, Arc<std::sync::atomic::AtomicUsize>) {
        let (authentik_keys, fetches) = serve_counted_keys(AUTHENTIK_KEY.1.clone()).await;
        (authentik_ingress(authentik_keys).await, fetches)
    }

    #[tokio::test]
    async fn an_authentik_token_is_served_as_its_subject_beside_the_unchanged_gateway_path() {
        let (ingress, fetches) = ingress_with_authentik().await;
        let now = now();

        let answer = call(
            &ingress,
            vec![
                ("authorization", format!("Bearer {BEARER}")),
                (
                    IDENTITY_HEADER,
                    token("agent-gateway", ISSUER, AUDIENCE, now, now + 60),
                ),
            ],
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(answer.body, "agent-gateway");
        assert_eq!(
            call(
                &ingress,
                vec![("authorization", format!("Bearer {BEARER}"))]
            )
            .await
            .status,
            StatusCode::UNAUTHORIZED,
            "the shared bearer still needs a gateway assertion"
        );

        let answer = call(
            &ingress,
            vec![(
                "authorization",
                format!("Bearer {}", authentik_token(&authentik_claims(now))),
            )],
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(answer.body, "agent-clawde");

        // `aud` may be a list, and an earlier hop nested inside `act` is ignored.
        let mut claims = authentik_claims(now);
        put(
            &mut claims,
            &["aud"],
            serde_json::json!(["another-client", AUTHENTIK_AUDIENCE]),
        );
        put(
            &mut claims,
            &["act", "act"],
            serde_json::json!({ "sub": "an-earlier-hop" }),
        );
        let answer = call(
            &ingress,
            vec![(
                "authorization",
                format!("Bearer {}", authentik_token(&claims)),
            )],
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(answer.body, "agent-clawde");

        assert_eq!(
            fetches.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "requests never fetch Authentik's keys"
        );
    }

    #[tokio::test]
    async fn nothing_short_of_an_authentik_token_bound_to_this_service_is_admitted() {
        let (ingress, _) = ingress_with_authentik().await;
        let now = now();
        let changed = |change: &dyn Fn(&mut serde_json::Value)| {
            let mut claims = authentik_claims(now);
            change(&mut claims);
            authentik_token(&claims)
        };
        let good = authentik_token(&authentik_claims(now));
        let (head, body) = {
            let mut parts = good.splitn(3, '.');
            (
                parts.next().unwrap().to_owned(),
                parts.next().unwrap().to_owned(),
            )
        };
        let mut eddsa_header = Header::new(Algorithm::EdDSA);
        eddsa_header.kid = Some(AUTHENTIK_KEY_ID.to_owned());
        let cases: Vec<(&str, String)> = vec![
            (
                "an issuer without its trailing slash",
                changed(&|c| {
                    put(
                        c,
                        &["iss"],
                        serde_json::json!(AUTHENTIK_ISSUER.trim_end_matches('/')),
                    )
                }),
            ),
            (
                "a token for another service",
                changed(&|c| put(c, &["aud"], serde_json::json!("http://mcp-other:8080/mcp"))),
            ),
            (
                "an expired token",
                changed(&|c| {
                    put(c, &["iat"], serde_json::json!(now - 600));
                    put(c, &["exp"], serde_json::json!(now - 300));
                }),
            ),
            (
                "a token with no expiry",
                changed(&|c| {
                    c.as_object_mut().unwrap().remove("exp");
                }),
            ),
            (
                "a token not yet valid",
                changed(&|c| put(c, &["nbf"], serde_json::json!(now + 600))),
            ),
            (
                "a token issued in the future",
                changed(&|c| {
                    put(c, &["iat"], serde_json::json!(now + 120));
                    put(c, &["exp"], serde_json::json!(now + 240));
                }),
            ),
            (
                "a token that expires before it was issued",
                changed(&|c| {
                    put(c, &["iat"], serde_json::json!(now + 10));
                    put(c, &["exp"], serde_json::json!(now + 5));
                }),
            ),
            (
                "a token whose issue time is null",
                changed(&|c| put(c, &["iat"], serde_json::Value::Null)),
            ),
            (
                "a token with no actor",
                changed(&|c| {
                    c.as_object_mut().unwrap().remove("act");
                }),
            ),
            (
                "a token exchanged by another client",
                changed(&|c| put(c, &["act", "sub"], serde_json::json!("tyk"))),
            ),
            (
                "the expected actor as an array instead of an object",
                changed(&|c| put(c, &["act"], serde_json::json!([AUTHENTIK_ACTOR]))),
            ),
            (
                "the expected actor only as an earlier hop",
                changed(&|c| {
                    put(
                        c,
                        &["act"],
                        serde_json::json!({ "sub": "tyk", "act": { "sub": AUTHENTIK_ACTOR } }),
                    );
                }),
            ),
            (
                "a token with no subject",
                changed(&|c| {
                    c.as_object_mut().unwrap().remove("sub");
                }),
            ),
            (
                "an EdDSA token naming the Authentik binding",
                jsonwebtoken::encode(
                    &eddsa_header,
                    &authentik_claims(now),
                    &EncodingKey::from_ed_der(&SIGNING_KEY_PKCS8),
                )
                .unwrap(),
            ),
            (
                "a gateway assertion as the bearer",
                token("agent-clawde", ISSUER, AUDIENCE, now, now + 60),
            ),
            ("an unsigned token", format!("{head}.{body}.")),
            (
                "an HS256 token",
                jsonwebtoken::encode(
                    &{
                        let mut header = Header::new(Algorithm::HS256);
                        header.kid = Some(AUTHENTIK_KEY_ID.to_owned());
                        header
                    },
                    &authentik_claims(now),
                    &EncodingKey::from_secret(b"guessable"),
                )
                .unwrap(),
            ),
        ];
        let mut answers: Vec<(&str, Answer)> = Vec::new();
        for (what, presented) in cases {
            let answer = call(
                &ingress,
                vec![("authorization", format!("Bearer {presented}"))],
            )
            .await;
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "admitted {what}");
            answers.push((what, answer));
        }
        let both = call(
            &ingress,
            vec![
                ("authorization", format!("Bearer {good}")),
                (
                    IDENTITY_HEADER,
                    token("agent-gateway", ISSUER, AUDIENCE, now, now + 60),
                ),
            ],
        )
        .await;
        answers.push(("an Authentik token beside a gateway assertion", both));
        let mut answers = answers.iter();
        let (first_case, first) = answers.next().unwrap();
        for (what, answer) in answers {
            assert_eq!(answer, first, "{what} is distinguishable from {first_case}");
        }
    }

    #[tokio::test]
    async fn authentik_tokens_are_refused_when_their_key_is_not_a_signing_key() {
        // The same key, published for encryption, must not verify a token.
        let (_, jwks) = &*AUTHENTIK_KEY;
        let mut published: serde_json::Value = serde_json::from_str(jwks).unwrap();
        let entry = published
            .get_mut("keys")
            .and_then(|keys| keys.get_mut(0))
            .unwrap();
        put(entry, &["use"], serde_json::json!("enc"));
        let (keys, _) = serve_counted_keys(published.to_string()).await;
        let ingress = authentik_ingress(keys).await;
        let token = authentik_token(&authentik_claims(now()));
        assert_eq!(
            call(&ingress, vec![("authorization", format!("Bearer {token}"))])
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn an_unknown_authentik_key_is_refused_and_asks_for_one_early_refresh() {
        let (keys, fetches) = serve_counted_keys(AUTHENTIK_KEY.1.clone()).await;
        let mut verifier = authentik_verifier(keys);
        // Short, so the early refresh can be observed without a long wait.
        Arc::get_mut(&mut verifier).unwrap().early_refresh_interval = Duration::from_millis(300);
        // The startup read happens after this instant, so the early read,
        // spaced from it, comes at least one interval after this instant.
        let spawned = Instant::now();
        let task = verifier.spawn_refresh();
        let count = || fetches.load(std::sync::atomic::Ordering::SeqCst);
        for _ in 0..100 {
            if count() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let ingress = authentik_ingress_with(Arc::clone(&verifier)).await;
        // The fixture counts a read before answering it, so wait until the
        // startup keys are actually held: a known key is then admitted.
        let mut held = false;
        for _ in 0..100 {
            let answer = call(
                &ingress,
                vec![(
                    "authorization",
                    format!("Bearer {}", authentik_token(&authentik_claims(now()))),
                )],
            )
            .await;
            if answer.status == StatusCode::OK {
                held = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(held, "the startup keys are held");
        assert_eq!(count(), 1, "the key set is read once at startup");

        // Distinct unknown key IDs, so a per-key limit could not pass. Signed
        // first, so the requests are sent as close together as possible.
        let unknown_tokens: Vec<String> = (0..5)
            .map(|index| {
                let mut header = Header::new(Algorithm::RS256);
                header.kid = Some(format!("rotated-in-{index}"));
                jsonwebtoken::encode(
                    &header,
                    &authentik_claims(now()),
                    &EncodingKey::from_rsa_der(&AUTHENTIK_KEY.0),
                )
                .unwrap()
            })
            .collect();
        let sending = Instant::now();
        for unknown in &unknown_tokens {
            assert_eq!(
                call(
                    &ingress,
                    vec![("authorization", format!("Bearer {unknown}"))]
                )
                .await
                .status,
                StatusCode::UNAUTHORIZED
            );
        }
        // Measured before waiting for the early read, so only the time spent
        // sending can widen the bound.
        let allowed = sending
            .elapsed()
            .as_millis()
            .checked_div(300)
            .unwrap()
            .saturating_add(1);
        for _ in 0..100 {
            if count() > 1 {
                assert!(spawned.elapsed() >= Duration::from_millis(300));
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // The limiter allows one early read per interval, so a slow scheduler
        // that spreads the requests over more intervals may allow more. The
        // bound is taken from the time actually spent, not assumed.
        // Longer than every allowed read plus one more interval, so a queued
        // extra refresh would have happened before the count is checked.
        tokio::time::sleep(
            Duration::from_millis(300)
                .saturating_mul(u32::try_from(allowed.saturating_add(2)).unwrap()),
        )
        .await;
        let early_reads = count().saturating_sub(1);
        assert!(
            (1..=usize::try_from(allowed).unwrap()).contains(&early_reads),
            "unknown key IDs caused {early_reads} early reads; at most {allowed} allowed"
        );
        let reads_before_admitted = count();

        let answer = call(
            &ingress,
            vec![(
                "authorization",
                format!("Bearer {}", authentik_token(&authentik_claims(now()))),
            )],
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(
            count(),
            reads_before_admitted,
            "an admitted token fetches nothing"
        );
        drop(task);
    }

    #[tokio::test]
    async fn unreadable_authentik_keys_leave_the_gateway_path_working() {
        // Nothing listens on the discard port, so every key read fails.
        let verifier = authentik_verifier(Url::parse("http://127.0.0.1:9/jwks").unwrap());
        assert!(!verifier.refresh_once().await);
        let ingress = authentik_ingress_with(verifier).await;
        let now = now();
        let answer = call(
            &ingress,
            vec![
                ("authorization", format!("Bearer {BEARER}")),
                (
                    IDENTITY_HEADER,
                    token(
                        "agent-gateway",
                        ISSUER,
                        AUDIENCE,
                        now,
                        now.saturating_add(60),
                    ),
                ),
            ],
        )
        .await;
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(answer.body, "agent-gateway");
        assert_eq!(
            call(
                &ingress,
                vec![(
                    "authorization",
                    format!("Bearer {}", authentik_token(&authentik_claims(now))),
                )],
            )
            .await
            .status,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn authentik_tokens_are_refused_unless_the_gateway_path_enables_them() {
        let token = authentik_token(&authentik_claims(now()));
        let gateway_only = ingress_over(serve_keys(jwks_body(KEY_ID)).await).await;
        let standalone = Ingress::standalone(
            Arc::new(SharedBearer::new(BEARER.to_owned(), None).unwrap()),
            PrincipalId::parse("personal-client").unwrap(),
        );
        for ingress in [gateway_only, standalone] {
            assert_eq!(
                call(&ingress, vec![("authorization", format!("Bearer {token}"))])
                    .await
                    .status,
                StatusCode::UNAUTHORIZED
            );
        }
    }

    #[test]
    fn only_a_large_rsa_signature_key_verifies_authentik_tokens() {
        let keys = |body: String| -> Jwk {
            serde_json::from_str::<JwkSet>(&body)
                .unwrap()
                .keys
                .remove(0)
        };
        assert!(check_rsa_jwk(&keys(AUTHENTIK_KEY.1.clone())).is_ok());
        let modulus = [0xff_u8; 256];
        assert!(check_rsa_jwk(&keys(rsa_jwks(&modulus, "sig", "RS256"))).is_ok());
        assert!(check_rsa_jwk(&keys(rsa_jwks(&modulus, "enc", "RS256"))).is_err());
        assert!(check_rsa_jwk(&keys(rsa_jwks(&modulus, "sig", "RS512"))).is_err());
        assert!(check_rsa_jwk(&keys(rsa_jwks(&[0xff_u8; 128], "sig", "RS256"))).is_err());
        let mut padded = vec![0_u8];
        padded.extend_from_slice(&modulus);
        assert!(check_rsa_jwk(&keys(rsa_jwks(&padded, "sig", "RS256"))).is_ok());
        let mut bits_2047 = modulus;
        if let Some(first) = bits_2047.first_mut() {
            *first = 0x7f;
        }
        assert!(check_rsa_jwk(&keys(rsa_jwks(&bits_2047, "sig", "RS256"))).is_err());
        assert!(check_rsa_jwk(&keys(jwks_body(KEY_ID))).is_err());
    }

    #[test]
    fn unusable_authentik_settings_are_refused_at_startup() {
        let settings = |audience: &str, actor: &str| AuthentikSettings {
            jwks_url: Url::parse("https://auth.example/application/o/x/jwks/").unwrap(),
            issuer: AUTHENTIK_ISSUER.to_owned(),
            audience: audience.to_owned(),
            actor: actor.to_owned(),
        };
        assert!(AuthentikVerifier::new(settings(AUTHENTIK_AUDIENCE, AUTHENTIK_ACTOR)).is_ok());
        assert!(matches!(
            AuthentikVerifier::new(settings(" ", AUTHENTIK_ACTOR)),
            Err(IngressError::AudienceBlank)
        ));
        assert!(matches!(
            AuthentikVerifier::new(settings(AUTHENTIK_AUDIENCE, "")),
            Err(IngressError::ActorBlank)
        ));
    }

    /// The bearer is a credential, and the most likely way one escapes is a
    /// struct printed whole.
    #[test]
    fn debug_output_never_contains_a_bearer() {
        let bearers = SharedBearer::new(BEARER.to_owned(), None).unwrap();
        let rendered = format!("{bearers:?}");
        assert!(!rendered.contains(BEARER), "rendered as {rendered}");
    }
}
