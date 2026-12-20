//! PostgreSQL SCRAM-SHA-256 and SCRAM-SHA-256-PLUS (RFC 5802 and RFC 7677).
//!
//! The caller supplies fresh, unpredictable nonces, the authenticated TLS
//! leaf certificate's `tls-server-end-point` binding bytes, and password bytes
//! after PostgreSQL's SASLprep-or-raw preparation. This module does not implement
//! TLS, password preparation, rate limiting, or account lookup. In PostgreSQL,
//! account lookup uses the startup user, not the advisory SCRAM username.

mod cache;
mod client;
mod crypto;
mod message;

pub use cache::ScramKeyCache;
pub use client::{CachedScramFinal, ScramClient, ScramClientWaitingServerFinal};

use crypto::{
    base64_decode, base64_encode, constant_time_eq, derive_keys, hmac_sha256, sha256, xor,
};
use message::{Attributes, PLUS_HEADER, message, nonce, saslname};
use std::{error::Error, fmt, io::Read, sync::OnceLock};

/// PostgreSQL SCRAM without channel binding.
pub const SCRAM_SHA_256: &str = "SCRAM-SHA-256";
/// PostgreSQL SCRAM bound to TLS with `tls-server-end-point`.
pub const SCRAM_SHA_256_PLUS: &str = "SCRAM-SHA-256-PLUS";
/// Default iteration count used for the mock challenge.
pub const DEFAULT_ITERATIONS: u32 = 4096;
/// Local limit on password derivation work for an untrusted server challenge.
pub const MAX_ITERATIONS: u32 = 1_000_000;
/// Limit on each SCRAM payload, excluding its PostgreSQL framing.
pub const MAX_SCRAM_MESSAGE_LEN: usize = 8192;
const MAX_SALT_LEN: usize = 1024;
const MAX_BINDING_LEN: usize = 1024;

/// A SCRAM exchange or verifier failed validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScramError {
    /// The selected or advertised mechanism is inconsistent with local policy.
    InvalidMechanism,
    /// The chosen mechanism and TLS channel binding do not agree.
    ChannelBinding,
    /// An invalid, unsupported or overlong SCRAM message was received.
    InvalidMessage,
    /// A verifier was invalid or a mock verifier could not be persisted.
    InvalidVerifier,
    /// The work factor was zero or above the local limit.
    InvalidIterations,
    /// The mock verifier's entropy source was unavailable.
    EntropyUnavailable,
    /// Authentication failed, without disclosing whether the role exists.
    AuthenticationFailed,
}

impl fmt::Display for ScramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidMechanism => "invalid SCRAM mechanism",
            Self::ChannelBinding => "SCRAM channel binding failed",
            Self::InvalidMessage => "invalid SCRAM message",
            Self::InvalidVerifier => "invalid SCRAM verifier",
            Self::InvalidIterations => "SCRAM iteration count outside allowed range",
            Self::EntropyUnavailable => "SCRAM entropy source unavailable",
            Self::AuthenticationFailed => "SCRAM authentication failed",
        })
    }
}
impl Error for ScramError {}

/// A credential recovered only from a verified client proof.
///
/// Treat it as password-equivalent for the corresponding verifier and keep it
/// only as long as needed. The bytes are not exposed or serializable.
///
/// ```compile_fail,E0277
/// fn requires_clone<T: Clone>() {}
/// requires_clone::<sylphx_pgwire::ScramClientKey>();
/// ```
///
/// ```compile_fail,E0277
/// fn requires_debug<T: std::fmt::Debug>() {}
/// requires_debug::<sylphx_pgwire::ScramClientKey>();
/// ```
pub struct ScramClientKey {
    client_key: [u8; 32],
    server_key: [u8; 32],
    salt: Vec<u8>,
    iterations: u32,
}

impl Drop for ScramClientKey {
    fn drop(&mut self) {
        wipe_key(&mut self.client_key);
        wipe_key(&mut self.server_key);
    }
}

// Best-effort erasure of the live buffers, not of compiler-created copies.
// The workspace forbids unsafe code, so use a safe optimization barrier.
fn wipe_key(key: &mut [u8; 32]) {
    let key = std::hint::black_box(key);
    key.fill(0);
    std::hint::black_box(key);
}

/// Stored SCRAM salt, work factor and derived keys. Debug output omits secret material.
#[derive(Clone)]
pub struct ScramVerifier {
    salt: Vec<u8>,
    iterations: u32,
    stored_key: [u8; 32],
    server_key: [u8; 32],
    mock: bool,
}

impl fmt::Debug for ScramVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScramVerifier").finish_non_exhaustive()
    }
}

impl ScramVerifier {
    /// Builds a verifier using prepared password bytes and a nonempty salt.
    /// Use an independently generated random salt (normally 16 bytes), and at
    /// least [`DEFAULT_ITERATIONS`] iterations when provisioning credentials.
    pub fn from_password(
        password: impl AsRef<[u8]>,
        salt: &[u8],
        iterations: u32,
    ) -> Result<Self, ScramError> {
        validate_iterations(iterations)?;
        if !(1..=MAX_SALT_LEN).contains(&salt.len()) {
            return Err(ScramError::InvalidVerifier);
        }
        let (_, stored_key, server_key) = derive_keys(password.as_ref(), salt, iterations);
        Ok(Self {
            salt: salt.to_vec(),
            iterations,
            stored_key,
            server_key,
            mock: false,
        })
    }

    /// Parses PostgreSQL's `SCRAM-SHA-256$iterations:salt$stored_key:server_key` format.
    pub fn from_pg_verifier(text: &str) -> Result<Self, ScramError> {
        Self::parse_verifier(text, false)
    }

    /// Parses a stored SQL `SCRAM-SHA-256$iterations:salt$stored_key:server_key` secret,
    /// permitting leading zeros in the decimal iteration count like PostgreSQL's `parse_scram_secret`.
    pub fn from_sql_verifier(text: &str) -> Result<Self, ScramError> {
        Self::parse_verifier(text, true)
    }

    fn parse_verifier(text: &str, allow_leading_zeros: bool) -> Result<Self, ScramError> {
        let invalid = ScramError::InvalidVerifier;
        if text.len() > MAX_SCRAM_MESSAGE_LEN {
            return Err(invalid);
        }
        let (mechanism, data) = text.split_once('$').ok_or(invalid)?;
        if mechanism != SCRAM_SHA_256 {
            return Err(invalid);
        }
        let (params, keys) = data.split_once('$').ok_or(invalid)?;
        let (iterations, salt) = params.split_once(':').ok_or(invalid)?;
        let iterations = if allow_leading_zeros {
            parse_sql_iterations(iterations)?
        } else {
            parse_iterations(iterations)?
        };
        let salt = base64_decode(salt).map_err(|_| invalid)?;
        if !(1..=MAX_SALT_LEN).contains(&salt.len()) {
            return Err(invalid);
        }
        let (stored, server) = keys.split_once(':').ok_or(invalid)?;
        let key = |s| {
            base64_decode(s)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or(invalid)
        };
        Ok(Self {
            salt,
            iterations,
            stored_key: key(stored)?,
            server_key: key(server)?,
            mock: false,
        })
    }

    /// Returns true if `password` derives the same stored and server keys as this verifier.
    pub fn matches_password(&self, password: &[u8]) -> bool {
        if self.mock {
            return false;
        }
        let (_, stored, server) = derive_keys(password, &self.salt, self.iterations);
        constant_time_eq(&stored, &self.stored_key) && constant_time_eq(&server, &self.server_key)
    }

    /// Serializes a real verifier for storage. The result is sensitive credential material.
    /// A mock verifier cannot be serialized as a real credential.
    pub fn to_pg_verifier(&self) -> Result<String, ScramError> {
        if self.mock {
            return Err(ScramError::InvalidVerifier);
        }
        Ok(format!(
            "{SCRAM_SHA_256}${}:{}${}:{}",
            self.iterations,
            base64_encode(&self.salt),
            base64_encode(&self.stored_key),
            base64_encode(&self.server_key)
        ))
    }
}

/// Constructs a challenge-only verifier for an absent or unusable role.
///
/// The salt is derived from the startup username and an OS-random per-process
/// seed (`/dev/urandom`). The verifier can never authenticate or be serialized.
/// To avoid a challenge-shape distinction, enroll real verifiers with the same
/// 16-byte salt length and [`DEFAULT_ITERATIONS`]. The enclosing server must also
/// use identical lookup/error handling and rate limits for both cases. This does
/// not conceal salt stability differences across process restarts or replicas.
/// Call once at server initialization so the first absent role does not pay
/// the entropy initialization cost. Fails closed if the OS device is unavailable.
pub fn mock_scram_verifier(username: &str) -> Result<ScramVerifier, ScramError> {
    static SEED: OnceLock<[u8; 32]> = OnceLock::new();
    if SEED.get().is_none() {
        let mut seed = [0; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut seed))
            .map_err(|_| ScramError::EntropyUnavailable)?;
        // Concurrent first calls can race; all use the seed that won.
        let _ = SEED.set(seed);
    }
    let seed = SEED.get().ok_or(ScramError::EntropyUnavailable)?;
    Ok(ScramVerifier {
        salt: hmac_sha256(seed, username.as_bytes())[..16].to_vec(),
        iterations: DEFAULT_ITERATIONS,
        stored_key: [0; 32],
        server_key: [0; 32],
        mock: true,
    })
}

/// Authentication policy and local TLS channel binding data.
#[derive(Clone)]
pub enum ChannelBindingPolicy {
    /// Only `SCRAM-SHA-256-PLUS` may be used; no unbound fallback is permitted.
    RequirePlus {
        /// Binding bytes for the local TLS connection.
        tls_server_end_point: Vec<u8>,
    },
    /// Permit base SCRAM. Prefer PLUS on the client when both peers support it.
    Optional {
        /// Binding bytes for the local TLS connection, if available.
        tls_server_end_point: Option<Vec<u8>>,
    },
}

impl ChannelBindingPolicy {
    /// Mechanisms the server may advertise, in order of preference.
    /// Invalid local channel binding configuration is an error, not a fallback.
    pub fn advertised_mechanisms(&self) -> Result<Vec<String>, ScramError> {
        let binding = self.binding()?;
        let mut mechanisms = Vec::new();
        if binding.is_some() {
            mechanisms.push(SCRAM_SHA_256_PLUS.to_owned());
        }
        if !self.required() {
            mechanisms.push(SCRAM_SHA_256.to_owned());
        }
        Ok(mechanisms)
    }

    fn required(&self) -> bool {
        matches!(self, Self::RequirePlus { .. })
    }

    fn binding(&self) -> Result<Option<&[u8]>, ScramError> {
        let binding = match self {
            Self::RequirePlus {
                tls_server_end_point,
            } => Some(tls_server_end_point.as_slice()),
            Self::Optional {
                tls_server_end_point,
            } => tls_server_end_point.as_deref(),
        };
        if binding.is_some_and(|data| !(1..=MAX_BINDING_LEN).contains(&data.len())) {
            return Err(ScramError::ChannelBinding);
        }
        Ok(binding)
    }
}

/// In-progress server exchange awaiting the client's final proof.
pub struct ScramServerChallenge {
    verifier: ScramVerifier,
    first_bare: String,
    server_first: String,
    combined_nonce: String,
    expected_binding: Vec<u8>,
}

impl ScramServerChallenge {
    /// Validates the selected mechanism and client-first payload and produces
    /// the server-first challenge. `server_nonce` must be freshly generated for
    /// this exchange; never reuse it or derive it from the supplied client nonce.
    pub fn begin(
        verifier: &ScramVerifier,
        policy: &ChannelBindingPolicy,
        mechanism: &str,
        client_first: &[u8],
        server_nonce: &str,
    ) -> Result<(Self, Vec<u8>), ScramError> {
        let binding = policy.binding()?;
        if !matches!(mechanism, SCRAM_SHA_256 | SCRAM_SHA_256_PLUS)
            || (policy.required() && mechanism != SCRAM_SHA_256_PLUS)
        {
            return Err(ScramError::InvalidMechanism);
        }
        let first = message(client_first)?;
        let (_, rest) = first.split_once(',').ok_or(ScramError::InvalidMessage)?;
        // PostgreSQL SCRAM does not support a separate authorization identity.
        let bare = rest.strip_prefix(',').ok_or(ScramError::InvalidMessage)?;
        let header = &first[..first.len() - bare.len()];
        let mut expected_binding = header.as_bytes().to_vec();
        match (mechanism, header, binding) {
            (SCRAM_SHA_256_PLUS, PLUS_HEADER, Some(data)) => {
                expected_binding.extend_from_slice(data)
            }
            (SCRAM_SHA_256, "n,,", _) | (SCRAM_SHA_256, "y,,", None) => {}
            _ => return Err(ScramError::ChannelBinding),
        }

        let mut attrs = Attributes::new(bare);
        saslname(attrs.expect(b'n')?)?;
        let client_nonce = nonce(attrs.expect(b'r')?)?;
        attrs.extensions(b"csipev")?;
        if server_nonce.len() > MAX_SCRAM_MESSAGE_LEN {
            return Err(ScramError::InvalidMessage);
        }
        let combined_nonce = format!("{client_nonce}{}", nonce(server_nonce)?);
        let server_first = format!(
            "r={combined_nonce},s={},i={}",
            base64_encode(&verifier.salt),
            verifier.iterations
        );
        message(server_first.as_bytes())?;
        let payload = server_first.as_bytes().to_vec();
        Ok((
            Self {
                verifier: verifier.clone(),
                first_bare: bare.to_owned(),
                server_first,
                combined_nonce,
                expected_binding,
            },
            payload,
        ))
    }

    /// Consumes the challenge, returning the server-final payload only after a
    /// valid client proof and matching TLS binding. A mock never authenticates.
    pub fn finish(self, client_final: &[u8]) -> Result<Vec<u8>, ScramError> {
        let final_msg = message(client_final)?;
        let (without_proof, encoded_proof) = final_msg
            .rsplit_once(",p=")
            .ok_or(ScramError::InvalidMessage)?;
        let mut attrs = Attributes::new(without_proof);
        let received_binding = base64_decode(attrs.expect(b'c')?)?;
        let received_nonce = nonce(attrs.expect(b'r')?)?;
        attrs.extensions(b"npsiev")?;
        if !constant_time_eq(&received_binding, &self.expected_binding) {
            return Err(ScramError::ChannelBinding);
        }
        if received_nonce != self.combined_nonce {
            return Err(ScramError::AuthenticationFailed);
        }
        let proof = decode_key(encoded_proof)?;
        let auth = format!("{},{},{without_proof}", self.first_bare, self.server_first);
        let signature = hmac_sha256(&self.verifier.stored_key, auth.as_bytes());
        let recovered = sha256(&xor(proof, signature));
        let valid = constant_time_eq(&recovered, &self.verifier.stored_key);
        if !(std::hint::black_box(valid) & !self.verifier.mock) {
            return Err(ScramError::AuthenticationFailed);
        }
        let server_signature = hmac_sha256(&self.verifier.server_key, auth.as_bytes());
        Ok(format!("v={}", base64_encode(&server_signature)).into_bytes())
    }

    /// Verifies the client proof just as [`Self::finish`] does, then returns the
    /// server-final payload and an opaque key for upstream SCRAM authentication.
    /// Malformed proofs, bad proofs, and mock verifiers never yield a key.
    pub fn finish_with_key(
        self,
        client_final: &[u8],
    ) -> Result<(Vec<u8>, ScramClientKey), ScramError> {
        let final_msg = message(client_final)?;
        let (without_proof, encoded_proof) = final_msg
            .rsplit_once(",p=")
            .ok_or(ScramError::InvalidMessage)?;
        let mut attrs = Attributes::new(without_proof);
        let received_binding = base64_decode(attrs.expect(b'c')?)?;
        let received_nonce = nonce(attrs.expect(b'r')?)?;
        attrs.extensions(b"npsiev")?;
        if !constant_time_eq(&received_binding, &self.expected_binding) {
            return Err(ScramError::ChannelBinding);
        }
        if received_nonce != self.combined_nonce {
            return Err(ScramError::AuthenticationFailed);
        }
        let proof = decode_key(encoded_proof)?;
        let auth = format!("{},{},{without_proof}", self.first_bare, self.server_first);
        let signature = hmac_sha256(&self.verifier.stored_key, auth.as_bytes());
        let mut client_key = xor(proof, signature);
        let recovered = sha256(&client_key);
        let valid = constant_time_eq(&recovered, &self.verifier.stored_key);
        if !(std::hint::black_box(valid) & !self.verifier.mock) {
            wipe_key(&mut client_key);
            return Err(ScramError::AuthenticationFailed);
        }
        let server_signature = hmac_sha256(&self.verifier.server_key, auth.as_bytes());
        let key = ScramClientKey {
            client_key,
            server_key: self.verifier.server_key,
            salt: self.verifier.salt,
            iterations: self.verifier.iterations,
        };
        wipe_key(&mut client_key);
        let payload = format!("v={}", base64_encode(&server_signature)).into_bytes();
        Ok((payload, key))
    }
}

fn decode_key(text: &str) -> Result<[u8; 32], ScramError> {
    base64_decode(text)?
        .try_into()
        .map_err(|_| ScramError::InvalidMessage)
}

fn parse_iterations(s: &str) -> Result<u32, ScramError> {
    if s.starts_with('0') || !s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(ScramError::InvalidIterations);
    }
    let n = s.parse().map_err(|_| ScramError::InvalidIterations)?;
    validate_iterations(n)?;
    Ok(n)
}

fn parse_sql_iterations(s: &str) -> Result<u32, ScramError> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(ScramError::InvalidIterations);
    }
    let trimmed = s.trim_start_matches('0');
    if trimmed.is_empty() {
        return Err(ScramError::InvalidIterations);
    }
    let n = trimmed.parse().map_err(|_| ScramError::InvalidIterations)?;
    validate_iterations(n)?;
    Ok(n)
}

fn validate_iterations(n: u32) -> Result<(), ScramError> {
    if !(1..=MAX_ITERATIONS).contains(&n) {
        return Err(ScramError::InvalidIterations);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mock_is_denied_even_if_the_proof_matches_its_keys() {
        let mut verifier = ScramVerifier::from_password(b"pencil", b"test salt", 1).unwrap();
        let policy = ChannelBindingPolicy::Optional {
            tls_server_end_point: None,
        };
        let mechanisms = policy.advertised_mechanisms().unwrap();
        let exchange = |verifier: &ScramVerifier| {
            let (client, mechanism, first) =
                ScramClient::begin("user", b"pencil", "clientnonce", &policy, &mechanisms).unwrap();
            let (server, challenge) =
                ScramServerChallenge::begin(verifier, &policy, mechanism, &first, "servernonce")
                    .unwrap();
            let (client, proof) = client.continue_exchange(&challenge).unwrap();
            server
                .finish(&proof)
                .and_then(|signature| client.finish(&signature))
        };
        assert_eq!(exchange(&verifier), Ok(()));
        verifier.mock = true;
        assert_eq!(exchange(&verifier), Err(ScramError::AuthenticationFailed));
    }
}

#[cfg(test)]
mod recovered_key_tests {
    use super::*;

    const ROLE: &str = "relay_role";
    const PASSWORD: &[u8] = b"fixture only";
    const SALT: &[u8] = b"fixture salt";
    const BASE: ChannelBindingPolicy = ChannelBindingPolicy::Optional {
        tls_server_end_point: None,
    };

    fn proof_for(
        verifier: &ScramVerifier,
        password: &[u8],
    ) -> (ScramServerChallenge, ScramClientWaitingServerFinal, Vec<u8>) {
        let offered = BASE.advertised_mechanisms().unwrap();
        let (client, mechanism, first) =
            ScramClient::begin(ROLE, password, "frontend", &BASE, &offered).unwrap();
        let (server, challenge) =
            ScramServerChallenge::begin(verifier, &BASE, mechanism, &first, "proxy").unwrap();
        let (client, proof) = client.continue_exchange(&challenge).unwrap();
        (server, client, proof)
    }

    fn recovered_key(verifier: &ScramVerifier) -> ScramClientKey {
        let (server, client, proof) = proof_for(verifier, PASSWORD);
        let (legacy, _, _) = proof_for(verifier, PASSWORD);
        let (signature, key) = server.finish_with_key(&proof).unwrap();
        assert_eq!(signature, legacy.finish(&proof).unwrap());
        client.finish(&signature).unwrap();
        key
    }

    #[test]
    fn bad_proof_and_mock_verifier_yield_no_key() {
        let mut verifier = ScramVerifier::from_password(PASSWORD, SALT, 1).unwrap();
        let (server, _, proof) = proof_for(&verifier, b"wrong fixture password");
        assert!(matches!(
            server.finish_with_key(&proof),
            Err(ScramError::AuthenticationFailed)
        ));
        verifier.mock = true;
        let (server, _, proof) = proof_for(&verifier, PASSWORD);
        assert!(matches!(
            server.finish_with_key(&proof),
            Err(ScramError::AuthenticationFailed)
        ));
    }

    #[test]
    fn upstream_salt_and_iteration_mismatch_yield_no_proof() {
        let verifier = ScramVerifier::from_password(PASSWORD, SALT, 1).unwrap();
        let key = recovered_key(&verifier);
        let offered = BASE.advertised_mechanisms().unwrap();
        for (salt, iterations) in [(b"different".as_slice(), 1), (SALT, 2)] {
            let upstream = ScramVerifier::from_password(PASSWORD, salt, iterations).unwrap();
            let (client, mechanism, first) =
                ScramClient::begin_with_key(ROLE, &key, "proxy-client", &BASE, &offered).unwrap();
            let (_, challenge) =
                ScramServerChallenge::begin(&upstream, &BASE, mechanism, &first, "upstream")
                    .unwrap();
            assert!(matches!(
                client.continue_exchange(&challenge),
                Err(ScramError::AuthenticationFailed)
            ));
        }
    }

    #[test]
    fn recovered_key_authenticates_base_and_plus_and_checks_server_signature() {
        let verifier = ScramVerifier::from_password(PASSWORD, SALT, 1).unwrap();
        let key = recovered_key(&verifier);
        let plus = ChannelBindingPolicy::RequirePlus {
            tls_server_end_point: vec![7; 32],
        };
        for (policy, expected) in [(&BASE, SCRAM_SHA_256), (&plus, SCRAM_SHA_256_PLUS)] {
            let exchange = |nonce| {
                let offered = policy.advertised_mechanisms().unwrap();
                let (client, mechanism, first) =
                    ScramClient::begin_with_key(ROLE, &key, nonce, policy, &offered).unwrap();
                assert_eq!(mechanism, expected);
                let (server, challenge) =
                    ScramServerChallenge::begin(&verifier, policy, mechanism, &first, "upstream")
                        .unwrap();
                let (client, proof) = client.continue_exchange(&challenge).unwrap();
                (client, server.finish(&proof).unwrap())
            };
            let (first, signature) = exchange("proxy-client-first");
            let (second, other_signature) = exchange("proxy-client-second");
            assert_eq!(first.finish(&signature), Ok(()));
            assert_ne!(signature, other_signature);
            assert_eq!(
                second.finish(&signature),
                Err(ScramError::AuthenticationFailed)
            );
        }
    }
}
