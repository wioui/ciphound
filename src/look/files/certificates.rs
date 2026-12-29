//! Certificates and public keys of SSH. A private key is never decoded or kept.

use super::Reading;
use crate::look::{certificate, names};
use crate::model::{Role, Seen, Service};

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";
/// A file of all public authorities holds about 150. The first ones say what it is.
const MOST: usize = 50;

pub(super) fn read(name: &str, text: &str) -> Option<Seen> {
    let mut reading = Reading::new(name);
    let mut block: Option<(usize, String)> = None;
    let mut count = 0;
    // Only the lines of a certificate are kept: those of a key are passed over.
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line == BEGIN {
            block = Some((index + 1, String::new()));
        } else if line == END {
            if let Some((at, inside)) = block.take() {
                count += 1;
                if count > MOST {
                    reading.doubt(at, "only the first 50 certificates of this file are read");
                    break;
                }
                one(&mut reading, at, &inside);
            }
        } else if line.starts_with("-----") {
            block = None;
        } else if let Some((_, inside)) = &mut block {
            inside.push_str(line);
        }
    }
    reading.seen("certificate", Service::Other)
}

fn one(reading: &mut Reading<'_>, at: usize, inside: &str) {
    let chain = base64(inside).and_then(|der| certificate::chain(&[der], "", &[]));
    let Some(chain) = chain else {
        return reading.doubt(at, "this certificate cannot be read");
    };
    let mut held = chain.site.certificate;
    // No name was asked.
    held.has_wrong_name = false;
    let parts = std::iter::once(chain.site.key).chain(chain.site.signed);
    for part in parts {
        let before = reading.uses.len();
        reading.write(at, &part.written, &part.algorithm, Role::Signature);
        if let Some(found) = reading.uses.get_mut(before) {
            found.certificate = Some(held.clone());
        }
    }
}

fn base64(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let (mut buffer, mut bits) = (0_u32, 0);
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        buffer = (buffer << 6 | u32::from(value)) & 0x00ff_ffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits) as u8);
        }
    }
    Some(bytes)
}

/// "ssh-ed25519 AAAA... someone"
pub(super) fn public_key(name: &str, text: &str) -> Option<Seen> {
    let mut reading = Reading::new(name);
    for (index, line) in text.lines().enumerate().take(MOST) {
        let mut words = line.split_whitespace();
        let (Some(kind), Some(key)) = (words.next(), words.next()) else {
            continue;
        };
        if !key.starts_with("AAAA") {
            continue;
        }
        // The first word names the key, and not how it signs: "ssh-rsa" is not SHA-1 here.
        let parts = names::ssh_host_key(kind).unwrap_or_default();
        if let Some((algorithm, role)) = parts.first() {
            reading.write(index + 1, kind, algorithm, *role);
        }
    }
    reading.seen("certificate", Service::Other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_decoded() {
        assert_eq!(base64("aGVsbG8=").as_deref(), Some(&b"hello"[..]));
        assert_eq!(base64("aGVsbG8h").as_deref(), Some(&b"hello!"[..]));
        assert_eq!(base64("a b"), None);
    }
}
