use super::{
    ChannelBindingPolicy, MAX_SALT_LEN, SCRAM_SHA_256, SCRAM_SHA_256_PLUS, ScramClientKey,
    ScramError,
    cache::{Admission, Keys, ScramKeyCache},
    crypto::{
        base64_decode, base64_encode, constant_time_eq, derive_keys, hmac_sha256, sha256, xor,
    },
    decode_key,
    message::{Attributes, PLUS_HEADER, message, nonce},
    parse_iterations,
};

/// Client exchange awaiting a server-first challenge after mechanism negotiation.
///
/// This state borrows the credential only until the proof is generated.
pub struct ScramClient<'a> {
    credential: Credential<'a>,
    nonce: &'a str,
    first_bare: String,
    binding: Vec<u8>,
}

enum Credential<'a> {
    Password(&'a [u8]),
    Key(&'a ScramClientKey),
}

impl<'a> ScramClient<'a> {
    /// Chooses an advertised mechanism and returns its name and client-first
    /// payload alongside the next client state. The nonce must be independently
    /// generated for each exchange. Password bytes must already be prepared.
    pub fn begin(
        username: &str,
        password: &'a [u8],
        client_nonce: &'a str,
        policy: &ChannelBindingPolicy,
        advertised: &[String],
    ) -> Result<(Self, &'static str, Vec<u8>), ScramError> {
        Self::begin_with_credential(
            username,
            Credential::Password(password),
            client_nonce,
            policy,
            advertised,
        )
    }

    /// Begins an exchange using a key recovered from an authenticated client.
    /// As with [`Self::begin`], use a fresh nonce and the local binding for this
    /// connection. No proof is generated for a different salt or work factor.
    /// The key is not bound to a username; the caller binds the startup role to
    /// the verifier used to authenticate the client.
    pub fn begin_with_key(
        username: &str,
        key: &'a ScramClientKey,
        client_nonce: &'a str,
        policy: &ChannelBindingPolicy,
        advertised: &[String],
    ) -> Result<(Self, &'static str, Vec<u8>), ScramError> {
        Self::begin_with_credential(
            username,
            Credential::Key(key),
            client_nonce,
            policy,
            advertised,
        )
    }

    fn begin_with_credential(
        username: &str,
        credential: Credential<'a>,
        client_nonce: &'a str,
        policy: &ChannelBindingPolicy,
        advertised: &[String],
    ) -> Result<(Self, &'static str, Vec<u8>), ScramError> {
        let offered = |mechanism| advertised.iter().any(|name| name == mechanism);
        let available_binding = policy.binding()?;
        let (mechanism, header, data) = match available_binding {
            Some(data) if offered(SCRAM_SHA_256_PLUS) => (SCRAM_SHA_256_PLUS, PLUS_HEADER, data),
            _ if policy.required() || !offered(SCRAM_SHA_256) => {
                return Err(ScramError::InvalidMechanism);
            }
            Some(_) => (SCRAM_SHA_256, "y,,", &[][..]),
            None => (SCRAM_SHA_256, "n,,", &[][..]),
        };
        message(username.as_bytes())?;
        message(client_nonce.as_bytes())?;
        let escaped = username.replace('=', "=3D").replace(',', "=2C");
        let first_bare = format!("n={escaped},r={}", nonce(client_nonce)?);
        let first = format!("{header}{first_bare}").into_bytes();
        message(&first)?;
        let mut binding = header.as_bytes().to_vec();
        binding.extend_from_slice(data);
        Ok((
            Self {
                credential,
                nonce: client_nonce,
                first_bare,
                binding,
            },
            mechanism,
            first,
        ))
    }

    /// Consumes the first client state and validates the server challenge before
    /// deriving a client proof. Returns a client-final payload and a state that
    /// must verify the server's final signature before authentication is trusted.
    pub fn continue_exchange(
        self,
        server_first: &[u8],
    ) -> Result<(ScramClientWaitingServerFinal, Vec<u8>), ScramError> {
        let (state, proof) = self.continue_inner(server_first, None)?;
        Ok((state.state, proof))
    }

    /// Reuse derived password keys only; validate the challenge and compute fresh
    /// transcript proofs on hits. Recovered frontend keys always bypass the cache.
    pub fn continue_cached<'c>(
        self,
        server_first: &[u8],
        cache: &'c ScramKeyCache,
    ) -> Result<(CachedScramFinal<'c>, Vec<u8>), ScramError> {
        self.continue_inner(server_first, Some(cache))
    }

    fn continue_inner<'c>(
        self,
        server_first: &[u8],
        cache: Option<&'c ScramKeyCache>,
    ) -> Result<(CachedScramFinal<'c>, Vec<u8>), ScramError> {
        let mut admission = None;
        let server_first = message(server_first)?;
        let mut attrs = Attributes::new(server_first);
        let combined_nonce = nonce(attrs.expect(b'r')?)?;
        if !combined_nonce.starts_with(self.nonce) || combined_nonce.len() == self.nonce.len() {
            return Err(ScramError::InvalidMessage);
        }
        let salt = base64_decode(attrs.expect(b's')?)?;
        if !(1..=MAX_SALT_LEN).contains(&salt.len()) {
            return Err(ScramError::InvalidMessage);
        }
        let iterations = parse_iterations(attrs.expect(b'i')?)?;
        attrs.extensions(b"ncpev")?;

        let without_proof = format!("c={},r={combined_nonce}", base64_encode(&self.binding));
        let auth = format!("{},{server_first},{without_proof}", self.first_bare);
        let (proof, expected_signature) = match self.credential {
            Credential::Password(password) => {
                let keys = if let Some(cache) = cache {
                    let (keys, pending) =
                        cache.resolve(&self.first_bare, password, &salt, iterations);
                    admission = pending;
                    keys
                } else {
                    let (c, s, k) = derive_keys(password, &salt, iterations);
                    Keys(c, s, k)
                };
                (
                    xor(keys.0, hmac_sha256(&keys.1, auth.as_bytes())),
                    hmac_sha256(&keys.2, auth.as_bytes()),
                )
            }
            Credential::Key(key) => {
                if salt != key.salt || iterations != key.iterations {
                    return Err(ScramError::AuthenticationFailed);
                }
                let stored_key = sha256(&key.client_key);
                let mut proof = hmac_sha256(&stored_key, auth.as_bytes());
                for (byte, key_byte) in proof.iter_mut().zip(&key.client_key) {
                    *byte ^= key_byte;
                }
                (proof, hmac_sha256(&key.server_key, auth.as_bytes()))
            }
        };
        let payload = format!("{without_proof},p={}", base64_encode(&proof)).into_bytes();
        message(&payload)?;
        Ok((
            CachedScramFinal {
                state: ScramClientWaitingServerFinal { expected_signature },
                admission,
            },
            payload,
        ))
    }
}

/// Client exchange awaiting server authentication via its final signature.
pub struct ScramClientWaitingServerFinal {
    expected_signature: [u8; 32],
}

impl ScramClientWaitingServerFinal {
    /// Completes the client exchange only if the server proves possession of
    /// the expected key for this transcript. Rejects server error messages.
    pub fn finish(self, server_final: &[u8]) -> Result<(), ScramError> {
        let server_final = message(server_final)?;
        let mut attrs = Attributes::new(server_final);
        if server_final.starts_with("e=") {
            return Err(ScramError::AuthenticationFailed);
        }
        let signature = decode_key(attrs.expect(b'v')?)?;
        attrs.extensions(b"nrsicpe")?;
        if !constant_time_eq(&signature, &self.expected_signature) {
            return Err(ScramError::AuthenticationFailed);
        }
        Ok(())
    }
}

/// Pending cache admission bound to one exchange.
pub struct CachedScramFinal<'a> {
    state: ScramClientWaitingServerFinal,
    admission: Option<Admission<'a>>,
}
impl CachedScramFinal<'_> {
    /// Verify this transcript before admitting any derived keys. Cache lifetime
    /// starts at the challenge, so slow or superseded exchanges can authenticate
    /// successfully without populating the cache.
    pub fn finish(self, signature: &[u8]) -> Result<(), ScramError> {
        self.state.finish(signature)?;
        if let Some(candidate) = self.admission {
            candidate.verified();
        }
        Ok(())
    }
}
