//! The words of the libraries, as names of our rules.

use crate::model::Role;

pub fn group(name: &str) -> Option<&'static str> {
    Some(match name.trim() {
        "X25519" | "x25519" => "X25519",
        "prime256v1" | "secp256r1" | "P-256" | "CurveP256" | "SECP256R1" => "P-256",
        "secp384r1" | "P-384" | "CurveP384" | "SECP384R1" => "P-384",
        "secp521r1" | "P-521" | "CurveP521" | "SECP521R1" => "P-521",
        "X25519MLKEM768" => "X25519MLKEM768",
        _ => return None,
    })
}

/// The weak ciphers that a list of OpenSSL asks for. `!` and `-` take one away, `+` only moves it.
pub fn weak_ciphers(list: &str) -> Vec<&'static str> {
    let mut asked = Vec::new();
    let mut removed = Vec::new();
    let words = list.split([':', ',', ' ']).filter(|word| !word.is_empty());
    for word in words.take(200) {
        if let Some(rest) = word.strip_prefix(['!', '-']) {
            removed.extend(cipher(rest));
        } else if !word.starts_with(['+', '@']) {
            asked.extend(cipher(word.trim_start_matches('^')));
        }
    }
    asked.retain(|name| !removed.contains(name));
    asked.dedup();
    asked
}

fn cipher(word: &str) -> Option<&'static str> {
    let word = word.to_ascii_uppercase();
    let pieces: Vec<&str> = word.split(['-', '_', '+']).collect();
    let has = |piece: &str| pieces.contains(&piece);
    if has("RC4") {
        Some("RC4")
    } else if has("3DES") || has("DES") && (has("CBC3") || has("EDE3")) {
        Some("3DES")
    } else if has("DES") {
        Some("DES")
    } else if has("NULL") || has("ENULL") {
        Some("NULL")
    } else {
        None
    }
}

/// The algorithm of a token (JWT). "none" means that nothing is signed.
pub fn token(name: &str) -> Option<(&'static str, Role)> {
    use Role::{Hash, Signature};
    Some(match name {
        "HS256" => ("SHA-256", Hash),
        "HS384" => ("SHA-384", Hash),
        "HS512" => ("SHA-512", Hash),
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => ("RSA", Signature),
        "ES256" => ("P-256", Signature),
        "ES384" => ("P-384", Signature),
        "ES512" => ("P-521", Signature),
        "EdDSA" => ("Ed25519", Signature),
        "none" => ("anonymous", Signature),
        _ => return None,
    })
}
