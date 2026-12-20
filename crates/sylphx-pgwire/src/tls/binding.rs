//! Leaf signature algorithm selection for RFC 5929 §4.1.

use pkcs1::{
    RsaPssParams,
    der::{
        Reader, SliceReader, Tag, Tagged,
        asn1::{AnyRef, BitStringRef, ObjectIdentifier},
    },
};
use sha2::{Digest, Sha256, Sha384, Sha512};

use super::TlsError;

enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

pub(super) fn tls_server_end_point(leaf_der: &[u8]) -> Result<Vec<u8>, TlsError> {
    let (oid, parameters) =
        leaf_signature_algorithm(leaf_der).map_err(|_| TlsError::InvalidCertificate)?;
    Ok(match signature_hash(oid, parameters)? {
        Hash::Sha256 => Sha256::digest(leaf_der).to_vec(),
        Hash::Sha384 => Sha384::digest(leaf_der).to_vec(),
        Hash::Sha512 => Sha512::digest(leaf_der).to_vec(),
    })
}

// RFC 5280 §4.1: Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
// signatureValue }. Parse the outer algorithm, never the leaf public key or
// the handshake signature scheme. Rustls handles validation of the certificate.
fn leaf_signature_algorithm(
    der: &[u8],
) -> pkcs1::der::Result<(ObjectIdentifier, Option<AnyRef<'_>>)> {
    let mut reader = SliceReader::new(der)?;
    let algorithm = reader.sequence(|cert| {
        let tbs: AnyRef<'_> = cert.decode()?;
        tbs.tag().assert_eq(Tag::Sequence)?;
        let algorithm =
            cert.sequence(|algorithm| Ok((algorithm.decode()?, algorithm.decode()?)))?;
        let _: BitStringRef<'_> = cert.decode()?;
        Ok(algorithm)
    })?;
    reader.finish(algorithm)
}

fn signature_hash(oid: ObjectIdentifier, parameters: Option<AnyRef<'_>>) -> Result<Hash, TlsError> {
    // Match the DER OID value octets (no DER tag or length).
    match oid.as_bytes() {
        // RSA PKCS#1 v1.5 with MD5, SHA-1, or SHA-256 (1.2.840.113549.1.1.{4,5,11}).
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 4 | 5 | 11] => Ok(Hash::Sha256),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 12] => Ok(Hash::Sha384),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 13] => Ok(Hash::Sha512),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 10] => pss_hash(parameters),
        // ECDSA with SHA-1 / SHA-256 / SHA-384 / SHA-512.
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 1] | [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2] => {
            Ok(Hash::Sha256)
        }
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3] => Ok(Hash::Sha384),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 4] => Ok(Hash::Sha512),
        // DSA with SHA-1, plus the older OIW SHA-1 signature identifiers.
        [0x2a, 0x86, 0x48, 0xce, 0x38, 4, 3] | [0x2b, 0x0e, 3, 2, 27 | 29] => Ok(Hash::Sha256),
        // DSA with SHA-256 / SHA-384 / SHA-512.
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 2] => Ok(Hash::Sha256),
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 3] => Ok(Hash::Sha384),
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 4] => Ok(Hash::Sha512),
        // Ed25519 and Ed448 have no separate signature digest. RFC 5929 leaves
        // their bindings undefined. PostgreSQL 18 libpq's OpenSSL path gets
        // NID_undef and fails digest lookup; it does not fall back to SHA-256.
        [0x2b, 0x65, 112 | 113] => Err(TlsError::UnsupportedSignatureAlgorithm),
        _ => Err(TlsError::UnsupportedSignatureAlgorithm),
    }
}

fn pss_hash(parameters: Option<AnyRef<'_>>) -> Result<Hash, TlsError> {
    let params: RsaPssParams<'_> = parameters
        .ok_or(TlsError::InvalidCertificate)?
        .decode_as()
        .map_err(|_| TlsError::InvalidCertificate)?;
    // Only MGF1 using the same hash as the message digest has one hash function.
    if params.mask_gen.oid != ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8")
        || params.mask_gen.parameters.map(|p| p.oid) != Some(params.hash.oid)
    {
        return Err(TlsError::UnsupportedSignatureAlgorithm);
    }
    match params.hash.oid.as_bytes() {
        [0x2b, 0x0e, 3, 2, 26] | [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1] => Ok(Hash::Sha256),
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 2] => Ok(Hash::Sha384),
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 3] => Ok(Hash::Sha512),
        _ => Err(TlsError::UnsupportedSignatureAlgorithm),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outer_algorithm_selects_digest_over_the_entire_certificate() {
        // Minimal DER envelopes to exercise hash selection in isolation. Rustls
        // separately validates the contents of the TBSCertificate in live use.
        let envelope = |algorithm| {
            [
                0x30, 0x12, 0x30, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
                1, 1, algorithm, 0x03, 0x01, 0x00,
            ]
        };
        for oid in [4, 5, 11] {
            let der = envelope(oid);
            assert_eq!(tls_server_end_point(&der).unwrap(), Sha256::digest(der)[..]);
        }
        let der = envelope(13);
        assert_eq!(tls_server_end_point(&der).unwrap(), Sha512::digest(der)[..]);
        assert!(matches!(
            tls_server_end_point(&envelope(99)),
            Err(TlsError::UnsupportedSignatureAlgorithm)
        ));
        assert!(matches!(
            tls_server_end_point(&der[..der.len() - 1]),
            Err(TlsError::InvalidCertificate)
        ));
        let mut trailing = der.to_vec();
        trailing.push(0);
        assert!(matches!(
            tls_server_end_point(&trailing),
            Err(TlsError::InvalidCertificate)
        ));
    }

    #[test]
    fn pss_must_use_a_single_supported_hash() {
        use pkcs1::der::oid::AssociatedOid;

        struct PssSha384;
        impl AssociatedOid for PssSha384 {
            const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
        }
        let defaults = AnyRef::new(Tag::Sequence, &[]).unwrap();
        assert!(matches!(pss_hash(Some(defaults)), Ok(Hash::Sha256)));
        let mut pss = RsaPssParams::new::<PssSha384>(48);
        let mut buffer = [0; 128];
        use pkcs1::der::{Decode, Encode};
        let encoded = AnyRef::from_der(pss.encode_to_slice(&mut buffer).unwrap()).unwrap();
        assert!(matches!(pss_hash(Some(encoded)), Ok(Hash::Sha384)));
        pss.mask_gen = RsaPssParams::default().mask_gen;
        let encoded = AnyRef::from_der(pss.encode_to_slice(&mut buffer).unwrap()).unwrap();
        assert!(matches!(
            pss_hash(Some(encoded)),
            Err(TlsError::UnsupportedSignatureAlgorithm)
        ));
        assert!(matches!(pss_hash(None), Err(TlsError::InvalidCertificate)));
    }
}
