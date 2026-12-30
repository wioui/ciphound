//! Certificates: their keys, how they are signed, when they end, and who made them.

use std::net::IpAddr;

use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use rustls::pki_types::TrustAnchor;
use x509_parser::asn1_rs::Tag;
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;
use x509_parser::signature_algorithm::RsaSsaPssParams;

use crate::clean;
use crate::model::Certificate;

/// A server sends two or three authorities. More than this is not a chain.
const LONGEST_CHAIN: usize = 8;

/// The name of an algorithm in our rules, and the name it has in the certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub algorithm: String,
    pub written: String,
}

/// One certificate of a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Its place among those that were given. None for a root of the public list.
    pub at: Option<usize>,
    pub certificate: Certificate,
    pub key: Named,
    /// How its authority signed it. Nobody checks the signature that a root puts on itself.
    pub signed: Option<Named>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub site: Link,
    /// From the one that signed the site to the root.
    pub authorities: Vec<Link>,
    /// The authority that the server did not send, and that is not in the public list.
    pub missing: Option<String>,
    /// Its authority follows the rules of the public web, even when nobody sent it.
    pub is_for_the_web: bool,
    /// Not the certificate of a site: a public authority, alone.
    pub is_authority: bool,
}

/// The certificate of this host and its authorities, or None when it cannot be read.
///
/// A server rarely sends the root: it comes from the public list. When two ways lead to a root, the
/// shortest is kept, as browsers do.
pub fn chain(sent: &[Vec<u8>], host: &str, roots: &[TrustAnchor<'_>]) -> Option<Chain> {
    let mut read: Vec<X509Certificate<'_>> = Vec::new();
    for (at, der) in sent.iter().take(LONGEST_CHAIN * 2).enumerate() {
        match parse_x509_certificate(der) {
            Ok((_, certificate)) => read.push(certificate),
            Err(_) if at == 0 => return None,
            Err(_) => {}
        }
    }
    let mut chain = chain_of(&read, 0, roots)?;
    chain.site.certificate.has_wrong_name = !holds(&read[0], host);
    Some(chain)
}

/// The certificates of files: a chain for each one that did not sign another, or None in its place
/// when it cannot be read. One file can hold a site and its authorities, and another one the rest.
pub fn chains(all: &[Vec<u8>], roots: &[TrustAnchor<'_>]) -> Vec<(usize, Option<Chain>)> {
    let mut read = Vec::new();
    let mut places = Vec::new();
    let mut chains = Vec::new();
    for (at, der) in all.iter().enumerate() {
        match parse_x509_certificate(der) {
            Ok((_, certificate)) => {
                read.push(certificate);
                places.push(at);
            }
            Err(_) => chains.push((at, None)),
        }
    }
    let mut signs = vec![false; read.len()];
    for at in 0..read.len() {
        if !is_self_signed(&read[at])
            && let Some(authority) = authority_of(&read[at], &read, &[at])
        {
            signs[authority] = true;
        }
    }
    // Two authorities can sign each other: then neither is alone, and the second turn finds them.
    let mut is_told = vec![false; read.len()];
    for is_second in [false, true] {
        for at in 0..read.len() {
            // The same certificate twice is one certificate.
            let is_copy = (0..at).any(|old| read[old].as_raw() == read[at].as_raw());
            if is_told[at] || is_copy || signs[at] && !is_second {
                continue;
            }
            let Some(mut chain) = chain_of(&read, at, roots) else {
                continue;
            };
            for link in std::iter::once(&mut chain.site).chain(&mut chain.authorities) {
                if let Some(at) = &mut link.at {
                    is_told[*at] = true;
                    *at = places[*at];
                }
            }
            chains.push((places[at], Some(chain)));
        }
    }
    chains.sort_by_key(|(at, _)| *at);
    chains
}

/// The chain of one of these certificates, the others being its possible authorities.
fn chain_of(
    read: &[X509Certificate<'_>],
    first: usize,
    roots: &[TrustAnchor<'_>],
) -> Option<Chain> {
    let mut site = link(read.get(first)?, first);
    let mut authorities: Vec<Link> = Vec::new();
    let mut missing = None;
    let mut public = false;
    let mut current = first;
    let mut used = vec![first];
    while authorities.len() < LONGEST_CHAIN {
        let certificate = &read[current];
        if let Some(root) = roots.iter().find(|root| signed_by_root(certificate, root)) {
            // A root signs itself: it is not its own authority.
            if !is_self_signed(certificate) {
                authorities.extend(root_link(root));
            }
            public = true;
            break;
        }
        if is_self_signed(certificate) {
            break;
        }
        let Some(next) = authority_of(certificate, read, &used) else {
            missing = Some(name_of(certificate.issuer()).0);
            break;
        };
        authorities.push(link(&read[next], next));
        used.push(next);
        current = next;
    }
    site.certificate.public = public;
    for authority in &mut authorities {
        authority.certificate.public = public;
    }
    Some(Chain {
        site,
        authorities,
        missing,
        is_for_the_web: is_for_the_web(&read[first]),
        is_authority: public && read[first].is_ca(),
    })
}

/// Only an authority of the public web writes these: the policies of its rules, or the proof that the
/// certificate is in the public logs.
fn is_for_the_web(certificate: &X509Certificate<'_>) -> bool {
    let mut extensions = certificate.extensions().iter();
    extensions.any(|extension| match extension.parsed_extension() {
        ParsedExtension::CertificatePolicies(policies) => policies
            .iter()
            .any(|policy| policy.policy_id.to_id_string().starts_with("2.23.140.1.")),
        ParsedExtension::SCT(logs) => !logs.is_empty(),
        _ => false,
    })
}

/// `*.example.com` holds `www.example.com`, and not `a.b.example.com`: RFC 9525, section 6.3.
fn holds(certificate: &X509Certificate<'_>, host: &str) -> bool {
    let Ok(Some(names)) = certificate.subject_alternative_name() else {
        // The way of twenty years ago: nothing here says that it is for someone else.
        return true;
    };
    let address = host.parse::<IpAddr>().ok();
    let mut names = names.value.general_names.iter();
    names.any(|name| match (name, address) {
        (GeneralName::DNSName(name), None) => match name.strip_prefix("*.") {
            Some(parent) => host
                .split_once('.')
                .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(parent)),
            None => name.eq_ignore_ascii_case(host),
        },
        (GeneralName::IPAddress(bytes), Some(IpAddr::V4(address))) => *bytes == address.octets(),
        (GeneralName::IPAddress(bytes), Some(IpAddr::V6(address))) => *bytes == address.octets(),
        _ => false,
    })
}

fn is_self_signed(certificate: &X509Certificate<'_>) -> bool {
    certificate.issuer().as_raw() == certificate.subject().as_raw()
}

/// The one that signed this certificate. The names say it, and the signature proves it: another
/// authority can have the same name. An algorithm that ciphound cannot check leaves only the names.
fn authority_of(
    certificate: &X509Certificate<'_>,
    sent: &[X509Certificate<'_>],
    used: &[usize],
) -> Option<usize> {
    let named: Vec<usize> = (0..sent.len())
        .filter(|at| !used.contains(at))
        .filter(|at| sent[*at].subject().as_raw() == certificate.issuer().as_raw())
        .collect();
    let check = |at: &usize| certificate.verify_signature(Some(sent[*at].public_key()));
    let signed = named.iter().find(|at| check(at).is_ok());
    let unknown = || {
        let mut named = named.iter();
        named.find(|at| matches!(check(at), Err(X509Error::SignatureUnsupportedAlgorithm)))
    };
    signed.or_else(unknown).copied()
}

/// The name alone is not enough: anyone can give the name of a public root to their own authority.
fn signed_by_root(certificate: &X509Certificate<'_>, root: &TrustAnchor<'_>) -> bool {
    if inside(certificate.issuer().as_raw()) != root.subject.as_ref() {
        return false;
    }
    let key = sequence(&root.subject_public_key_info);
    let Ok((_, key)) = SubjectPublicKeyInfo::from_der(&key) else {
        return false;
    };
    match certificate.verify_signature(Some(&key)) {
        Ok(()) | Err(X509Error::SignatureUnsupportedAlgorithm) => true,
        Err(_) => false,
    }
}

fn root_link(root: &TrustAnchor<'_>) -> Option<Link> {
    let subject = sequence(&root.subject);
    let key = sequence(&root.subject_public_key_info);
    let (_, subject) = X509Name::from_der(&subject).ok()?;
    let (_, key) = SubjectPublicKeyInfo::from_der(&key).ok()?;
    let (name, owner) = name_of(&subject);
    Some(Link {
        at: None,
        certificate: Certificate {
            issuer: name.clone(),
            issuer_owner: owner.clone(),
            name,
            owner,
            public: true,
            is_root: true,
            ..Certificate::default()
        },
        key: key_of(&key),
        signed: None,
    })
}

fn link(certificate: &X509Certificate<'_>, at: usize) -> Link {
    let subject = certificate.subject();
    let (mut name, owner) = name_of(subject);
    let (issuer, issuer_owner) = name_of(certificate.issuer());
    // Many certificates of today only have their names in this list.
    if subject.iter_common_name().next().is_none()
        && let Ok(Some(names)) = &certificate.subject_alternative_name()
        && let Some(first) = names
            .value
            .general_names
            .iter()
            .find_map(|name| match name {
                GeneralName::DNSName(name) => Some(*name),
                _ => None,
            })
    {
        name = clean::text(first, 100);
    }
    let validity = certificate.validity();
    Link {
        at: Some(at),
        certificate: Certificate {
            name,
            owner,
            issuer,
            issuer_owner,
            begins: day(&validity.not_before),
            ends: day(&validity.not_after),
            is_root: is_self_signed(certificate),
            ..Certificate::default()
        },
        key: key_of(certificate.public_key()),
        signed: (!is_self_signed(certificate))
            .then(|| signature_of(&certificate.signature_algorithm)),
    }
}

/// The text of a part of a name. The parser leaves two old alphabets to us: one byte for a letter,
/// as in Latin-1, and two bytes for a letter.
fn text_of(value: &AttributeTypeAndValue<'_>) -> Option<String> {
    let bytes = value.as_slice();
    match value.attr_value().tag() {
        Tag::T61String => Some(bytes.iter().copied().map(char::from).collect()),
        Tag::BmpString => {
            let (letters, []) = bytes.as_chunks::<2>() else {
                return None;
            };
            let letters = letters.iter().map(|letter| u16::from_be_bytes(*letter));
            char::decode_utf16(letters).collect::<Result<_, _>>().ok()
        }
        _ => value.as_str().ok().map(str::to_owned),
    }
}

/// The common name and the organisation.
fn name_of(name: &X509Name<'_>) -> (String, String) {
    let first = |mut found: Box<dyn Iterator<Item = &AttributeTypeAndValue<'_>> + '_>| {
        found
            .next()
            .and_then(text_of)
            .map_or_else(String::new, |value| clean::text(&value, 100))
    };
    let owner = first(Box::new(name.iter_organization()));
    let mut common = first(Box::new(name.iter_common_name()));
    if common.is_empty() {
        common = first(Box::new(name.iter_organizational_unit()));
    }
    if common.is_empty() {
        common.clone_from(&owner);
    }
    (common, owner)
}

fn day(time: &ASN1Time) -> Option<Date> {
    let time = Timestamp::from_second(time.timestamp()).ok()?;
    Some(TimeZone::UTC.to_datetime(time).date())
}

fn named(algorithm: impl Into<String>, written: impl Into<String>) -> Named {
    Named {
        algorithm: algorithm.into(),
        written: written.into(),
    }
}

/// The number of an algorithm: its name is unknown to ciphound, and the report says so.
fn unknown(number: &str) -> Named {
    named(number, number)
}

fn key_of(key: &SubjectPublicKeyInfo<'_>) -> Named {
    let kind = key.algorithm.algorithm.to_id_string();
    match kind.as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => match rsa_bits(key) {
            Some(bits) => named(format!("RSA-{bits}"), "rsaEncryption"),
            None => named("RSA", "rsaEncryption"),
        },
        "1.2.840.10045.2.1" => {
            let curve = key.algorithm.parameters.as_ref();
            let curve = curve
                .and_then(|curve| curve.as_oid().ok())
                .map(|curve| curve.to_id_string());
            match curve.as_deref() {
                Some("1.2.840.10045.3.1.7") => named("P-256", "prime256v1"),
                Some("1.3.132.0.34") => named("P-384", "secp384r1"),
                Some("1.3.132.0.35") => named("P-521", "secp521r1"),
                Some("1.3.132.0.10") => named("secp256k1", "secp256k1"),
                Some("1.3.36.3.3.2.8.1.1.7") => named("brainpoolP256r1", "brainpoolP256r1"),
                Some("1.3.36.3.3.2.8.1.1.11") => named("brainpoolP384r1", "brainpoolP384r1"),
                Some("1.3.36.3.3.2.8.1.1.13") => named("brainpoolP512r1", "brainpoolP512r1"),
                Some(other) => unknown(other),
                None => unknown("elliptic curve without a name"),
            }
        }
        "1.3.101.112" => named("Ed25519", "Ed25519"),
        "1.3.101.113" => named("Ed448", "Ed448"),
        "1.2.840.10040.4.1" => named("DSA", "dsaEncryption"),
        "2.16.840.1.101.3.4.3.17" => named("ML-DSA-44", "ML-DSA-44"),
        "2.16.840.1.101.3.4.3.18" => named("ML-DSA-65", "ML-DSA-65"),
        "2.16.840.1.101.3.4.3.19" => named("ML-DSA-87", "ML-DSA-87"),
        other => match slh_dsa(other) {
            Some(written) => named("SLH-DSA", written),
            None => unknown(other),
        },
    }
}

/// 2.16.840.1.101.3.4.3.20 to 31 are the twelve sets of SLH-DSA.
fn slh_dsa(number: &str) -> Option<String> {
    let last: u8 = number.strip_prefix("2.16.840.1.101.3.4.3.")?.parse().ok()?;
    (20..=31).contains(&last).then(|| "SLH-DSA".to_owned())
}

fn rsa_bits(key: &SubjectPublicKeyInfo<'_>) -> Option<usize> {
    let Ok(PublicKey::RSA(key)) = key.parsed() else {
        return None;
    };
    bits(key.modulus)
}

/// The size of a number, as the size of a key is counted.
pub fn bits(number: &[u8]) -> Option<usize> {
    let start = number.iter().position(|byte| *byte != 0)?;
    let number = &number[start..];
    Some(number.len() * 8 - number[0].leading_zeros() as usize)
}

/// A public key alone in a file: "BEGIN PUBLIC KEY".
pub fn public_key(der: &[u8]) -> Option<Named> {
    let (_, key) = SubjectPublicKeyInfo::from_der(der).ok()?;
    Some(key_of(&key))
}

/// The size of the first number of a list: the prime of "BEGIN DH PARAMETERS", or the modulus of
/// "BEGIN RSA PUBLIC KEY".
pub fn first_bits(der: &[u8]) -> Option<usize> {
    let (tag, list, _) = element(der)?;
    let (number_tag, number, _) = element(list)?;
    if (tag, number_tag) != (0x30, 0x02) {
        return None;
    }
    bits(number)
}

/// The tag, the content and the rest of a piece of DER.
fn element(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, short) = (*der.first()?, *der.get(1)?);
    let (head, length) = match short {
        0..=0x7f => (2, usize::from(short)),
        _ => {
            let count = usize::from(short & 0x7f);
            let bytes = der.get(2..2 + count).filter(|_| (1..=4).contains(&count))?;
            let length = bytes
                .iter()
                .fold(0, |sum, byte| sum << 8 | usize::from(*byte));
            (2 + count, length)
        }
    };
    let end = head.checked_add(length)?;
    Some((tag, der.get(head..end)?, der.get(end..)?))
}

fn signature_of(signature: &AlgorithmIdentifier<'_>) -> Named {
    let number = signature.algorithm.to_id_string();
    match number.as_str() {
        "1.2.840.113549.1.1.2" => named("MD2", "md2WithRSAEncryption"),
        "1.2.840.113549.1.1.4" => named("MD5", "md5WithRSAEncryption"),
        "1.2.840.113549.1.1.5" | "1.3.14.3.2.29" => named("SHA-1", "sha1WithRSAEncryption"),
        "1.2.840.113549.1.1.14" => named("SHA-224", "sha224WithRSAEncryption"),
        "1.2.840.113549.1.1.11" => named("SHA-256", "sha256WithRSAEncryption"),
        "1.2.840.113549.1.1.12" => named("SHA-384", "sha384WithRSAEncryption"),
        "1.2.840.113549.1.1.13" => named("SHA-512", "sha512WithRSAEncryption"),
        "1.2.840.113549.1.1.10" => pss_of(signature),
        "1.2.840.10045.4.1" => named("SHA-1", "ecdsa-with-SHA1"),
        "1.2.840.10045.4.3.1" => named("SHA-224", "ecdsa-with-SHA224"),
        "1.2.840.10045.4.3.2" => named("SHA-256", "ecdsa-with-SHA256"),
        "1.2.840.10045.4.3.3" => named("SHA-384", "ecdsa-with-SHA384"),
        "1.2.840.10045.4.3.4" => named("SHA-512", "ecdsa-with-SHA512"),
        "1.2.840.10040.4.3" => named("SHA-1", "dsa-with-SHA1"),
        "2.16.840.1.101.3.4.3.2" => named("SHA-256", "dsa-with-SHA256"),
        // These hold their own hash.
        "1.3.101.112" => named("SHA-512", "Ed25519"),
        "1.3.101.113" => named("SHAKE256", "Ed448"),
        "2.16.840.1.101.3.4.3.17" => named("SHAKE256", "ML-DSA-44"),
        "2.16.840.1.101.3.4.3.18" => named("SHAKE256", "ML-DSA-65"),
        "2.16.840.1.101.3.4.3.19" => named("SHAKE256", "ML-DSA-87"),
        other => unknown(other),
    }
}

/// RSA-PSS names its hash next to it. Without a name it is SHA-1: RFC 4055 says so.
fn pss_of(signature: &AlgorithmIdentifier<'_>) -> Named {
    let hash = signature.parameters.as_ref().and_then(|parameters| {
        let parameters = RsaSsaPssParams::try_from(parameters).ok()?;
        Some(parameters.hash_algorithm_oid().to_id_string())
    });
    let hash = match hash.as_deref() {
        Some("1.3.14.3.2.26") => "SHA-1",
        Some("2.16.840.1.101.3.4.2.1") => "SHA-256",
        Some("2.16.840.1.101.3.4.2.2") => "SHA-384",
        Some("2.16.840.1.101.3.4.2.3") => "SHA-512",
        Some(other) => return unknown(other),
        None => return unknown("RSASSA-PSS without a readable hash"),
    };
    named(hash, "rsassaPss")
}

/// The list of Mozilla holds the inside of each sequence, without its tag and its length.
fn sequence(content: &[u8]) -> Vec<u8> {
    let length = content.len().to_be_bytes();
    let length: &[u8] = match length.iter().position(|byte| *byte != 0) {
        Some(at) => &length[at..],
        None => &[0],
    };
    let mut der = vec![0x30];
    if content.len() >= 0x80 {
        der.push(0x80 | length.len() as u8);
    }
    der.extend(length);
    der.extend(content);
    der
}

/// The other way: what is inside, or nothing when this is not DER.
fn inside(der: &[u8]) -> &[u8] {
    let head = match der.get(1) {
        Some(long) if long & 0x80 != 0 => 2 + usize::from(long & 0x7f),
        _ => 2,
    };
    der.get(head..).unwrap_or(&[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sequence_and_its_inside() {
        for size in [0, 1, 0x7f, 0x80, 0xff, 0x100, 70_000] {
            let content = vec![7; size];
            assert_eq!(inside(&sequence(&content)), content);
        }
        assert_eq!(sequence(&[1, 2]), [0x30, 2, 1, 2]);
        assert_eq!(sequence(&[0; 200])[..3], [0x30, 0x81, 200]);
        for broken in [&[][..], &[0x30], &[0x30, 0x84], &[0x30, 0xff, 1]] {
            assert!(inside(broken).is_empty());
        }
    }

    /// Certificates of 2015 still write their name in an older alphabet. The name of a department is
    /// not the name of the site.
    #[test]
    fn a_name_can_be_in_an_old_alphabet() {
        let part = |last: u8, alphabet: u8, value: &[u8]| {
            let value = [&[alphabet, value.len() as u8], value].concat();
            let inside = [&[6, 3, 0x55, 4, last][..], &value].concat();
            let mut set = sequence(&sequence(&inside));
            set[0] = 0x31;
            set
        };
        let (printable, utf8, old, wide) = (19, 12, 20, 30);
        let two_bytes = |text: &str| text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let wide_name: Vec<u8> = two_bytes("*.old.example");
        for (alphabet, value, expected) in [
            (printable, &b"old.example"[..], "old.example"),
            (utf8, "é.example".as_bytes(), "é.example"),
            (old, b"*.old.example", "*.old.example"),
            (old, b"caf\xe9 \x1b[2J", "café [2J"),
            (wide, &wide_name, "*.old.example"),
            // Not readable: the next best name.
            (wide, b"odd", "A department"),
        ] {
            let name = [
                part(11, printable, b"A department"),
                part(3, alphabet, value),
            ]
            .concat();
            let name = sequence(&name);
            let (_, name) = X509Name::from_der(&name).expect("a name");
            assert_eq!(name_of(&name).0, expected);
        }
    }

    #[test]
    fn every_public_root_can_be_read() {
        for root in webpki_roots::TLS_SERVER_ROOTS {
            let link = root_link(root).expect("a root");
            assert!(!link.certificate.name.is_empty());
            let known = ["RSA-", "P-256", "P-384", "P-521"];
            assert!(
                known
                    .iter()
                    .any(|name| link.key.algorithm.starts_with(name)),
                "{link:?}"
            );
        }
    }

    #[test]
    fn what_is_not_a_certificate_is_not_read() {
        assert_eq!(chain(&[], "", &[]), None);
        assert_eq!(chain(&[Vec::new()], "", &[]), None);
        assert_eq!(
            chain(&[b"-----BEGIN CERTIFICATE-----".to_vec()], "", &[]),
            None
        );
    }
}
