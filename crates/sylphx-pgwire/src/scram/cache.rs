//! One configured upstream credential per proxy. Never cache a transcript.
use super::{
    crypto::{constant_time_eq, derive_keys},
    wipe_key,
};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

const TTL: Duration = Duration::from_secs(10);

/// Two-slot, non-sliding cache of password-equivalent SCRAM keys.
/// Scope to one upstream configuration. Only verified server signatures admit entries.
pub struct ScramKeyCache {
    seed: [u8; 32],
    entries: Mutex<[Option<Entry>; 2]>,
}

struct Entry {
    digest: [u8; 32],
    keys: Keys,
    expires: Instant,
}

pub(super) struct Keys(pub [u8; 32], pub [u8; 32], pub [u8; 32]);
impl Drop for Keys {
    fn drop(&mut self) {
        wipe_key(&mut self.0);
        wipe_key(&mut self.1);
        wipe_key(&mut self.2);
    }
}
impl Drop for ScramKeyCache {
    fn drop(&mut self) {
        wipe_key(&mut self.seed);
    }
}

impl ScramKeyCache {
    /// Supply an independent cryptographically random secret per cache.
    pub fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            entries: Mutex::new([None, None]),
        }
    }

    /// Remove expired material even when no connections are arriving.
    pub fn prune(&self) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        for entry in &mut *entries {
            if entry.as_ref().is_some_and(|e| now >= e.expires) {
                *entry = None;
            }
        }
    }

    fn digest(&self, first: &str, password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
        // SASL name is escaped; the nonce after the first comma is per exchange.
        let user = first
            .split_once(',')
            .expect("client-first includes nonce")
            .0
            .as_bytes();
        {
            use hmac::{Hmac, Mac};
            let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&self.seed)
                .expect("HMAC accepts keys of any length");
            mac.update(b"SCRAM-SHA-256");
            mac.update(&user.len().to_be_bytes());
            mac.update(user);
            mac.update(&iterations.to_be_bytes());
            mac.update(&salt.len().to_be_bytes());
            mac.update(salt);
            mac.update(password);
            mac.finalize().into_bytes().into()
        }
    }

    pub(super) fn resolve(
        &self,
        first: &str,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
    ) -> (Keys, Option<Admission<'_>>) {
        let digest = self.digest(first, password, salt, iterations);
        let expires = {
            let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            // Occupancy and expiry are public. Scan every live slot, selecting
            // all three keys without branching on which salt matched.
            let mut keys = Keys([0; 32], [0; 32], [0; 32]);
            let mut found = Choice::from(0);
            for slot in &mut *entries {
                let Some(e) = slot else { continue };
                if now >= e.expires {
                    *slot = None;
                    continue;
                }
                let matched = digest.ct_eq(&e.digest);
                found |= matched;
                for i in 0..32 {
                    keys.0[i].conditional_assign(&e.keys.0[i], matched);
                    keys.1[i].conditional_assign(&e.keys.1[i], matched);
                    keys.2[i].conditional_assign(&e.keys.2[i], matched);
                }
            }
            if bool::from(found) {
                return (keys, None);
            }
            now + TTL
        };
        // Never hold the cache lock over PBKDF2 or network I/O.
        let (client, stored, server) = derive_keys(password, salt, iterations);
        (
            Keys(client, stored, server),
            Some(Admission {
                cache: self,
                expires,
                digest,
                keys: Keys(client, stored, server),
            }),
        )
    }
}

pub(super) struct Admission<'a> {
    cache: &'a ScramKeyCache,
    expires: Instant,
    digest: [u8; 32],
    keys: Keys,
}
impl Admission<'_> {
    pub(super) fn verified(self) {
        let mut entries = self.cache.entries.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if now >= self.expires {
            return;
        }
        let mut reject = false;
        for e in entries.iter().flatten() {
            reject |= e.expires >= self.expires
                || (e.expires > now && constant_time_eq(&e.digest, &self.digest));
        }
        if reject {
            return;
        }
        // Replace an empty or earliest-expiring slot, never refresh a hit.
        let slot = entries
            .iter_mut()
            .min_by_key(|s| s.as_ref().map(|e| e.expires))
            .unwrap();
        *slot = Some(Entry {
            digest: self.digest,
            keys: self.keys,
            expires: self.expires,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scram::{
        ChannelBindingPolicy, SCRAM_SHA_256, ScramClient, ScramServerChallenge, ScramVerifier,
    };

    #[test]
    fn delayed_finals_cannot_refresh_or_replace_newer_keys() {
        let cache = ScramKeyCache::new([3; 32]);
        let pending = |pw: &[u8]| cache.resolve("n=u,r=x", pw, b"salt", 4096).1.unwrap();
        let mut stale = pending(b"old");
        stale.expires = Instant::now();
        stale.verified();
        assert!(cache.entries.lock().unwrap().iter().all(Option::is_none));

        let mut older = pending(b"old");
        let mut current = pending(b"new");
        let mut duplicate = pending(b"new");
        let deadline = Instant::now() + TTL / 2;
        older.expires = deadline - Duration::from_secs(1);
        current.expires = deadline;
        duplicate.expires = deadline + Duration::from_secs(1);
        current.verified();
        older.verified();
        duplicate.verified();
        let slots = cache.entries.lock().unwrap();
        let [slot, None] = &*slots else { panic!() };
        let entry = slot.as_ref().unwrap();
        assert_eq!(entry.expires, deadline);
        assert!(constant_time_eq(
            &entry.digest,
            &cache.digest("n=u,r=y", b"new", b"salt", 4096)
        ));
    }

    #[test]
    fn alternating_salts_reuse_only_their_own_keys() {
        let cache = ScramKeyCache::new([2; 32]);
        let resolve = |salt: &[u8]| cache.resolve("n=u,r=x", b"pw", salt, 4096);
        let salts = [b"primary", b"replica"];
        let expected = salts.map(|salt| {
            let (keys, pending) = resolve(salt);
            pending.unwrap().verified();
            keys
        });
        for (salt, expected) in salts.into_iter().zip(expected) {
            let (keys, pending) = resolve(salt);
            assert!(pending.is_none());
            assert!(keys.0 == expected.0 && keys.1 == expected.1 && keys.2 == expected.2);
        }
    }

    #[test]
    fn verified_only_fresh_transcripts_and_fixed_expiry() {
        let cache = ScramKeyCache::new([7; 32]);
        let verifier = ScramVerifier::from_password(b"test", b"salt", 4096).unwrap();
        let policy = ChannelBindingPolicy::Optional {
            tls_server_end_point: None,
        };
        let exchange = |nonce: &str| {
            let (client, method, first) =
                ScramClient::begin("alice", b"test", nonce, &policy, &[SCRAM_SHA_256.into()])
                    .unwrap();
            let (server, challenge) =
                ScramServerChallenge::begin(&verifier, &policy, method, &first, "servernonce")
                    .unwrap();
            let (state, proof) = client.continue_cached(&challenge, &cache).unwrap();
            (state, server.finish(&proof).unwrap())
        };
        let (bad, _) = exchange("initial");
        assert!(bad.finish(b"e=invalid-proof").is_err());
        assert!(cache.entries.lock().unwrap().iter().all(Option::is_none));
        let (first, signature) = exchange("first");
        first.finish(&signature).unwrap();
        let expires = cache.entries.lock().unwrap()[0].as_ref().unwrap().expires;
        let (second, _) = exchange("second");
        assert!(second.finish(&signature).is_err());
        let (third, fresh) = exchange("third");
        third.finish(&fresh).unwrap();
        assert_eq!(
            expires,
            cache.entries.lock().unwrap()[0].as_ref().unwrap().expires
        );
        let miss =
            |name: &str, pw: &[u8], salt: &[u8], n| cache.resolve(name, pw, salt, n).1.is_some();
        assert!(!miss("n=alice,r=x", b"test", b"salt", 4096));
        assert!(miss("n=bob,r=x", b"test", b"salt", 4096));
        assert!(miss("n=alice,r=x", b"wrong", b"salt", 4096));
        assert!(miss("n=alice,r=x", b"test", b"new", 4096));
        assert!(miss("n=alice,r=x", b"test", b"salt", 4097));
        cache.entries.lock().unwrap()[0].as_mut().unwrap().expires = Instant::now();
        assert!(miss("n=alice,r=x", b"test", b"salt", 4096));
        assert!(cache.entries.lock().unwrap().iter().all(Option::is_none));
    }
}
