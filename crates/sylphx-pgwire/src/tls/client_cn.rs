//! Strict RFC 5280 Subject Common Name extraction for verified TLS client leaves.

use pkcs1::der::{
    Reader, SliceReader, Tag, TagNumber, Tagged,
    asn1::{AnyRef, BitStringRef, ObjectIdentifier},
};

// id-at-commonName (2.5.4.3).
const COMMON_NAME_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const MAX_ROLE_NAME_BYTES: usize = 63;

/// Extracts the single Subject Common Name (`CN`) from a verified X.509 leaf DER.
///
/// Returns `None` if the DER is malformed, has zero or multiple `CN` attributes,
/// uses an unsupported ASN.1 string type, or violates PostgreSQL role-name bounds.
pub(super) fn extract_common_name(leaf_der: &[u8]) -> Option<String> {
    let mut reader = SliceReader::new(leaf_der).ok()?;
    let tbs = reader
        .sequence(|cert| {
            let tbs: AnyRef<'_> = cert.decode()?;
            tbs.tag().assert_eq(Tag::Sequence)?;
            let sig_alg: AnyRef<'_> = cert.decode()?;
            sig_alg.tag().assert_eq(Tag::Sequence)?;
            let _: BitStringRef<'_> = cert.decode()?;
            Ok(tbs)
        })
        .ok()?;
    reader.finish(()).ok()?;

    let mut tbs_reader = SliceReader::new(tbs.value()).ok()?;
    if matches!(
        tbs_reader.peek_tag().ok()?,
        Tag::ContextSpecific {
            number: TagNumber::N0,
            constructed: true,
        }
    ) {
        let _: AnyRef<'_> = tbs_reader.decode().ok()?;
    }
    let serial: AnyRef<'_> = tbs_reader.decode().ok()?;
    serial.tag().assert_eq(Tag::Integer).ok()?;
    let signature: AnyRef<'_> = tbs_reader.decode().ok()?;
    signature.tag().assert_eq(Tag::Sequence).ok()?;
    let issuer: AnyRef<'_> = tbs_reader.decode().ok()?;
    issuer.tag().assert_eq(Tag::Sequence).ok()?;
    let validity: AnyRef<'_> = tbs_reader.decode().ok()?;
    validity.tag().assert_eq(Tag::Sequence).ok()?;
    let subject: AnyRef<'_> = tbs_reader.decode().ok()?;
    subject.tag().assert_eq(Tag::Sequence).ok()?;

    parse_subject_cn(subject.value())
}

fn parse_subject_cn(subject_der: &[u8]) -> Option<String> {
    let mut subject = SliceReader::new(subject_der).ok()?;
    let mut common_name: Option<String> = None;
    while !subject.is_finished() {
        let rdn: AnyRef<'_> = subject.decode().ok()?;
        rdn.tag().assert_eq(Tag::Set).ok()?;
        let mut rdn_reader = SliceReader::new(rdn.value()).ok()?;
        if rdn_reader.is_finished() {
            return None;
        }
        while !rdn_reader.is_finished() {
            let (oid, value) = rdn_reader
                .sequence(|atv| {
                    let oid: ObjectIdentifier = atv.decode()?;
                    let value: AnyRef<'_> = atv.decode()?;
                    Ok((oid, value))
                })
                .ok()?;
            if oid == COMMON_NAME_OID {
                if common_name.is_some() {
                    return None;
                }
                let text = decode_cn_string(value)?;
                if !valid_role_cn(text) {
                    return None;
                }
                common_name = Some(text.to_owned());
            }
        }
    }
    subject.finish(common_name).ok()?
}

fn decode_cn_string(value: AnyRef<'_>) -> Option<&str> {
    match value.tag() {
        Tag::Utf8String => std::str::from_utf8(value.value()).ok(),
        Tag::PrintableString | Tag::Ia5String => std::str::from_utf8(value.value())
            .ok()
            .filter(|s| s.is_ascii()),
        _ => None,
    }
}

fn valid_role_cn(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_ROLE_NAME_BYTES
        && !name.chars().any(|c| c.is_control() || c.is_whitespace())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};

    fn self_signed(cns: &[&str]) -> Vec<u8> {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        for cn in cns {
            dn.push(DnType::CommonName, *cn);
        }
        params.distinguished_name = dn;
        let key = KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }

    #[test]
    fn extracts_single_valid_cn_and_rejects_missing_or_invalid() {
        assert_eq!(
            extract_common_name(&self_signed(&["proxy_auth"])),
            Some("proxy_auth".into())
        );
        assert_eq!(
            extract_common_name(&self_signed(&["_migrator"])),
            Some("_migrator".into())
        );
        assert_eq!(extract_common_name(&self_signed(&[])), None);
        assert_eq!(extract_common_name(&self_signed(&[""])), None);
        assert_eq!(extract_common_name(&self_signed(&["bad role"])), None);
        assert_eq!(extract_common_name(&self_signed(&["a\nb"])), None);
        let too_long = "a".repeat(64);
        assert_eq!(extract_common_name(&self_signed(&[&too_long])), None);
        let exact_max = "a".repeat(63);
        assert_eq!(
            extract_common_name(&self_signed(&[&exact_max])),
            Some(exact_max)
        );
    }

    #[test]
    fn rejects_multiple_common_names_and_trailing_garbage() {
        let valid = self_signed(&["proxy_auth"]);
        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(extract_common_name(&trailing), None);
        assert_eq!(extract_common_name(&valid[..valid.len() - 1]), None);

        // Build a Subject with two RDNs each carrying id-at-commonName (2.5.4.3).
        let atv = |val: &[u8]| -> Vec<u8> {
            let mut inner = vec![0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, val.len() as u8];
            inner.extend_from_slice(val);
            let mut seq = vec![0x30, inner.len() as u8];
            seq.extend_from_slice(&inner);
            let mut set = vec![0x31, seq.len() as u8];
            set.extend_from_slice(&seq);
            set
        };
        let mut two_cns = Vec::new();
        two_cns.extend_from_slice(&atv(b"proxy_auth"));
        two_cns.extend_from_slice(&atv(b"owner"));
        assert_eq!(parse_subject_cn(&two_cns), None);
        assert_eq!(
            parse_subject_cn(&atv(b"proxy_auth")),
            Some("proxy_auth".into())
        );
    }
}
