//! Certificates, public keys, and the primes of Diffie-Hellman. A private key is never decoded or
//! kept.

use rustls::pki_types::TrustAnchor;

use super::{Reading, base64};
use crate::look::bytes::Bytes;
use crate::look::certificate::{self, Chain, Link};
use crate::look::names;
use crate::model::{NotRead, Place, Role, Seen, Service, Subject};

const BEGIN: &str = "-----BEGIN ";
/// "TRUSTED" is the form of OpenSSL, with a few words more after the certificate.
const LABELS: [&str; 3] = ["CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"];
/// A file of all public authorities holds about 150.
const MOST: usize = 500;
/// More authorities than this, and no site: a list that a program trusts, and not a chain that a
/// server sends. Nobody refuses a list.
const LONGEST_CHAIN: usize = 8;

/// One certificate, and where it is.
#[derive(Debug, Clone)]
pub(super) struct Held {
    pub place: Place,
    pub der: Vec<u8>,
}

/// A block of a PEM file: its label, its line, and the text inside.
fn blocks(text: &str, is_wanted: impl Fn(&str) -> bool) -> Vec<(&str, usize, String)> {
    let mut blocks = Vec::new();
    let mut open: Option<(&str, usize, String)> = None;
    // Only the lines of what is wanted are kept: those of a private key are passed over.
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix(BEGIN) {
            let label = rest.trim_end_matches('-');
            open = is_wanted(label).then(|| (label, index + 1, String::new()));
        } else if line.starts_with("-----END ") {
            blocks.extend(open.take());
        } else if let Some((_, _, inside)) = &mut open {
            inside.push_str(line);
        }
    }
    blocks
}

pub(super) fn has_certificate(text: &str) -> bool {
    LABELS
        .iter()
        .any(|label| text.contains(&format!("{BEGIN}{label}-----")))
}

pub(super) fn has_private_key(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        line.starts_with(BEGIN) && line.ends_with("PRIVATE KEY-----")
    })
}

/// The certificates of a file. They are told at the end, with those of the other files: the
/// authority of one can be next to it.
pub(super) fn read(name: &str, text: &str) -> (Vec<Held>, Vec<NotRead>) {
    let mut held = Vec::new();
    let mut reading = Reading::new(name);
    for (_, at, inside) in blocks(text, |label| LABELS.contains(&label)) {
        if held.len() >= MOST {
            reading.doubt(at, "only the first 500 certificates of this file are read");
            break;
        }
        match base64(&inside) {
            Some(der) => held.push(Held {
                place: Place::file(name, at),
                der,
            }),
            None => reading.doubt(at, CANNOT),
        }
    }
    (held, reading.not_read)
}

const CANNOT: &str = "this certificate cannot be read";

/// The certificate of a file in the binary form, DER.
pub(super) fn binary(name: &str, bytes: &[u8]) -> Option<Held> {
    certificate::chain(&[bytes.to_vec()], "", &[])?;
    Some(Held {
        place: Place::file(name, 0),
        der: bytes.to_vec(),
    })
}

/// One answer for each chain, as if a server had sent it.
pub(super) fn tell(held: &[Held], roots: &[TrustAnchor<'_>]) -> Vec<Seen> {
    let ders: Vec<Vec<u8>> = held.iter().map(|it| it.der.clone()).collect();
    let chains = certificate::chains(&ders, roots);
    let is_public_authority = |at: usize, file: &str| {
        let is_it = |(at, chain): &&(usize, Option<Chain>)| {
            held[*at].place.host == file && chain.as_ref().is_some_and(|it| it.is_authority)
        };
        held[at].place.host == file && chains.iter().filter(is_it).count() > LONGEST_CHAIN
    };
    let tell = |(at, chain): &(usize, Option<Chain>)| {
        let place = &held[*at].place;
        let mut reading = Reading::new(&place.host);
        match chain {
            Some(chain) => {
                let is_list = chain.is_authority && is_public_authority(*at, &place.host);
                one(&mut reading, chain, place, held, is_list);
            }
            None => reading.doubt(place.line, CANNOT),
        }
        let mut seen = reading.seen("certificate", Service::Other)?;
        seen.place = place.clone();
        Some(seen)
    };
    chains.iter().filter_map(tell).collect()
}

fn one(reading: &mut Reading<'_>, chain: &Chain, place: &Place, held: &[Held], is_list: bool) {
    let mut add = |link: &Link, role: Role| {
        let mut certificate = link.certificate.clone();
        if is_list {
            certificate.public = false;
        }
        // A root of the public list is in no file: it is where its site is.
        let place = link.at.map_or(place, |at| &held[at].place);
        for (part, role) in std::iter::once((&link.key, role))
            .chain(link.signed.iter().map(|part| (part, Role::Signature)))
        {
            let part = (part.written.as_str(), part.algorithm.as_str());
            reading.add_of(place, part, role, &certificate);
        }
    };
    // An authority alone is one, unless it is in a list of them.
    let role = match chain.is_authority && !is_list {
        true => Role::Authority,
        false => Role::Signature,
    };
    add(&chain.site, role);
    for authority in &chain.authorities {
        add(authority, Role::Authority);
    }
    let Some(name) = &chain.missing else {
        return;
    };
    let (what, reason) = match chain.is_for_the_web {
        true => (
            Subject::Authority,
            format!("its authority is not in the file ({name})"),
        ),
        false => (
            Subject::PrivateAuthority,
            format!("its authority is not public, and not in the file ({name})"),
        ),
    };
    reading.not_read.push(NotRead {
        place: place.clone(),
        what,
        reason: crate::clean::text(&reason, 200),
        next: "Give the whole chain, such as fullchain.pem and not cert.pem. Or ask the site."
            .to_owned(),
    });
}

// --- keys ----------------------------------------------------------------------------------------

/// Is this a list of public keys of SSH? "ssh-ed25519 AAAA... someone", with options or the name of
/// a host before.
pub(super) fn has_ssh_key(text: &str) -> bool {
    text.lines().take(MOST).any(|line| ssh_key(line).is_some())
}

/// The name of the key, and its content.
fn ssh_key(line: &str) -> Option<(&str, &str)> {
    if line.trim_start().starts_with('#') {
        return None;
    }
    let words: Vec<&str> = line.split_whitespace().take(50).collect();
    let mut pairs = words.windows(2).map(|pair| (pair[0], pair[1]));
    pairs.find(|(kind, key)| key.starts_with("AAAA") && names::ssh_host_key(kind).is_some())
}

pub(super) fn ssh_keys(name: &str, text: &str) -> Option<Seen> {
    let mut reading = Reading::new(name);
    for (index, line) in text.lines().enumerate() {
        let Some((kind, key)) = ssh_key(line) else {
            continue;
        };
        if reading.uses.len() >= MOST {
            reading.doubt(index + 1, "only the first 500 keys of this file are read");
            break;
        }
        // The first word names the key, and not how it signs: "ssh-rsa" is not SHA-1 here.
        let parts = names::ssh_host_key(kind).unwrap_or_default();
        let Some((algorithm, role)) = parts.first() else {
            continue;
        };
        let bits = (algorithm == "RSA").then(|| rsa_of_ssh(key)).flatten();
        let algorithm = match bits {
            Some(bits) => format!("RSA-{bits}"),
            None => algorithm.clone(),
        };
        reading.write(index + 1, kind, &algorithm, *role);
    }
    reading.seen("SSH key", Service::Ssh)
}

/// The size of an RSA key of SSH. It holds the name, the exponent, then the modulus: RFC 4253.
fn rsa_of_ssh(key: &str) -> Option<usize> {
    let bytes = base64(key)?;
    let mut key = Bytes(&bytes);
    let _name = key.sized(4)?;
    let _exponent = key.sized(4)?;
    certificate::bits(key.sized(4)?.0)
}

const PUBLIC: &str = "PUBLIC KEY";
const RSA: &str = "RSA PUBLIC KEY";
const PRIMES: [&str; 2] = ["DH PARAMETERS", "X9.42 DH PARAMETERS"];

/// A public key or a prime of Diffie-Hellman, alone in a PEM file.
pub(super) fn public_keys(name: &str, text: &str) -> Option<Seen> {
    let mut reading = Reading::new(name);
    let is_wanted = |label: &str| [PUBLIC, RSA].contains(&label) || PRIMES.contains(&label);
    for (label, at, inside) in blocks(text, is_wanted) {
        let der = base64(&inside).unwrap_or_default();
        let found =
            match label {
                PUBLIC => certificate::public_key(&der).map(|key| (key.algorithm, Role::Signature)),
                RSA => certificate::first_bits(&der)
                    .map(|bits| (format!("RSA-{bits}"), Role::Signature)),
                _ => certificate::first_bits(&der)
                    .map(|bits| (format!("DH-{bits}"), Role::KeyExchange)),
            };
        match found {
            Some((algorithm, role)) => reading.write(at, label, &algorithm, role),
            None => reading.doubt(at, "this key cannot be read"),
        }
    }
    reading.seen("key", Service::Other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_of_a_key() {
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5";
        for line in [
            key.to_owned(),
            format!("{key} someone"),
            format!("no-pty,command=\"a b\" {key}"),
            format!("host.example,192.0.2.1 {key}"),
            format!("@cert-authority *.example {key}"),
        ] {
            assert_eq!(ssh_key(&line).map(|it| it.0), Some("ssh-ed25519"), "{line}");
        }
        for line in ["", "# ssh-rsa AAAA", "ssh-ed25519 BBBB", "AAAA ssh-rsa"] {
            assert_eq!(ssh_key(line), None, "{line}");
        }
    }

    #[test]
    fn what_is_private_is_not_kept() {
        let text = "-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n-----END PRIVATE KEY-----\n\
                    -----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        assert!(has_private_key(text) && has_certificate(text));
        let blocks = blocks(text, |label| LABELS.contains(&label));
        assert_eq!(blocks, [("CERTIFICATE", 4, "AAAA".to_owned())]);
    }
}
