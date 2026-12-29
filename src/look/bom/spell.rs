//! From the spellings of other tools to the names of our rules.

use crate::look::names;
use crate::model::Role;
use crate::rules::Rules;

/// What an entry says about an algorithm, beside its name.
#[derive(Default)]
pub struct Hints<'a> {
    pub size: Option<&'a str>,
    pub curve: Option<&'a str>,
    pub mode: Option<&'a str>,
    /// The `primitive` of CycloneDX.
    pub primitive: Option<&'a str>,
}

#[derive(Clone, Copy, PartialEq)]
enum Sort {
    Public,
    Cipher,
    Hash,
}

const HASHES: [(&str, &str); 9] = [
    ("SHA1", "SHA-1"),
    ("SHA224", "SHA-224"),
    ("SHA256", "SHA-256"),
    ("SHA384", "SHA-384"),
    ("SHA512", "SHA-512"),
    ("SHAKE256", "SHAKE256"),
    ("MD5", "MD5"),
    ("MD2", "MD2"),
    ("RIPEMD160", "RIPEMD-160"),
];

fn compact(text: &str) -> String {
    let letters = text.chars().filter(char::is_ascii_alphanumeric);
    letters.map(|c| c.to_ascii_uppercase()).collect()
}

/// "nist/P-256", "secp256r1" or "ECDSA-prime256v1" hold the curve P-256.
fn curve(text: &str) -> Option<&'static str> {
    let text = compact(text);
    // The longest first: "SECP256K1" also holds "P256".
    [
        ("SECP256K1", "secp256k1"),
        ("BRAINPOOLP256R1", "brainpoolP256r1"),
        ("BRAINPOOLP384R1", "brainpoolP384r1"),
        ("BRAINPOOLP512R1", "brainpoolP512r1"),
        ("PRIME256V1", "P-256"),
        ("SECP256R1", "P-256"),
        ("SECP384R1", "P-384"),
        ("SECP521R1", "P-521"),
        ("CURVE25519", "X25519"),
        ("X25519", "X25519"),
        ("CURVE448", "X448"),
        ("X448", "X448"),
        ("ED25519", "Ed25519"),
        ("EDWARDS25519", "Ed25519"),
        ("ED448", "Ed448"),
        ("EDWARDS448", "Ed448"),
        ("P256", "P-256"),
        ("P384", "P-384"),
        ("P521", "P-521"),
    ]
    .into_iter()
    .find(|(spelling, _)| text.contains(spelling))
    .map(|(_, name)| name)
}

fn number(text: &str) -> Option<usize> {
    text.parse().ok()
}

/// The algorithms of a name such as "SHA256withRSA". Empty when ciphound cannot name all that
/// matters in it: half of an answer would show the other half as fine.
pub fn uses(rules: &Rules, name: &str, hints: &Hints) -> Vec<(String, Role)> {
    let name = name.split('@').next().unwrap_or(name).trim();
    let stated = match hints.primitive {
        Some("key-agree" | "kem" | "pke") => Some(Role::KeyExchange),
        Some("signature") => Some(Role::Signature),
        Some("hash" | "mac" | "xof" | "kdf") => Some(Role::Hash),
        Some("block-cipher" | "stream-cipher" | "ae") => Some(Role::Encryption),
        _ => None,
    };
    let wire = names::ssh_key_exchange(name)
        .or_else(|| names::ssh_host_key(name))
        .or_else(|| names::ssh_cipher(name))
        .or_else(|| names::ssh_mac(name));
    if let Some(parts) = wire.filter(|_| name != "none") {
        return parts;
    }
    if let Some(known) = rules.meant(name) {
        let size = hints.size.and_then(number).filter(|size| *size >= 768);
        let known = match size {
            Some(size) if known == "RSA" || known == "DH" => format!("{known}-{size}"),
            _ => known,
        };
        let role = stated.unwrap_or_else(|| guess(&known, name));
        return vec![(known, role)];
    }
    let parts = tokens(name, hints);
    let public = parts.iter().any(|(_, sort)| *sort == Sort::Public);
    let cipher = parts.iter().any(|(_, sort)| *sort == Sort::Cipher);
    // "ElGamal-SHA256" is not only a hash.
    let asks_more = matches!(
        stated,
        Some(Role::KeyExchange | Role::Signature | Role::Encryption)
    );
    if asks_more && !public && !cipher {
        return Vec::new();
    }
    let signs = stated == Some(Role::Signature);
    let role_of = |algorithm: &str, sort: Sort| match sort {
        Sort::Cipher => Role::Encryption,
        Sort::Public => match stated {
            Some(role @ (Role::KeyExchange | Role::Signature)) => role,
            _ => guess(algorithm, name),
        },
        // The hash of a signature is judged as a part of the signature.
        Sort::Hash if public && (signs || guess("RSA", name) == Role::Signature) => Role::Signature,
        Sort::Hash => Role::Hash,
    };
    parts
        .into_iter()
        .map(|(algorithm, sort)| {
            let role = role_of(&algorithm, sort);
            (algorithm, role)
        })
        .collect()
}

/// The role of an algorithm when the entry does not say it.
fn guess(algorithm: &str, written: &str) -> Role {
    let written = compact(written);
    let starts = |starts: &[&str]| starts.iter().any(|start| algorithm.starts_with(start));
    if HASHES.iter().any(|(_, name)| *name == algorithm) || starts(&["UMAC"]) {
        Role::Hash
    } else if starts(&["AES", "ChaCha", "3DES", "DES", "RC", "Camellia", "SEED"])
        || starts(&["IDEA", "Blowfish", "CAST", "NULL"])
    {
        Role::Encryption
    } else if starts(&["TLS ", "SSL ", "SSH "]) {
        Role::Protocol
    } else if written.contains("ECDH")
        || starts(&[
            "X25519", "X448", "DH", "ML-KEM", "SecP", "curveSM2", "sntrup",
        ])
    {
        Role::KeyExchange
    } else {
        Role::Signature
    }
}

fn tokens(name: &str, hints: &Hints) -> Vec<(String, Sort)> {
    let upper = name
        .to_ascii_uppercase()
        .replace("WITH", "-")
        .replace("AND", "-");
    let all = compact(name);
    let words: Vec<&str> = upper
        .split(['-', '_', '/', ' ', ':', '+'])
        .filter(|word| !word.is_empty())
        .collect();
    let has = |wanted: &str| words.contains(&wanted);
    let starts = |start: &str| words.iter().any(|word| word.starts_with(start));
    let mut found: Vec<(String, Sort)> = Vec::new();
    let mut add = |name: &str, sort| found.push((name.to_owned(), sort));

    // Post-quantum first: "ML-DSA-65" also holds "DSA".
    let post_quantum = [
        ("X25519MLKEM768", "X25519MLKEM768"),
        ("SECP256R1MLKEM768", "SecP256r1MLKEM768"),
        ("SECP384R1MLKEM1024", "SecP384r1MLKEM1024"),
        ("MLKEM512", "ML-KEM-512"),
        ("MLKEM768", "ML-KEM-768"),
        ("MLKEM1024", "ML-KEM-1024"),
        ("MLDSA44", "ML-DSA-44"),
        ("MLDSA65", "ML-DSA-65"),
        ("MLDSA87", "ML-DSA-87"),
        ("SLHDSA", "SLH-DSA"),
    ];
    if let Some((_, known)) = post_quantum.iter().find(|(it, _)| all.contains(it)) {
        add(known, Sort::Public);
        return found;
    }

    // The size of a key: not the one of a hash, as in "RSA-SHA-512".
    let key_size = || {
        let after_hash = |at: usize| at > 0 && words[at - 1].starts_with("SHA");
        let written = words.iter().enumerate().filter(|(at, _)| !after_hash(*at));
        let glued = |word: &str| number(word.trim_start_matches(|c: char| c.is_ascii_alphabetic()));
        let mut written = written.filter_map(|(_, word)| glued(word));
        let hint = hints.size.and_then(number);
        written
            .find(|size| (512..=65536).contains(size))
            .or(hint.filter(|size| (768..=65536).contains(size)))
    };
    let sized = |family: &str| match key_size() {
        Some(size) => format!("{family}-{size}"),
        None => family.to_owned(),
    };

    let elliptic = starts("EC") || starts("EDDSA") || has("ED25519") || has("ED448");
    let named_curve = curve(name).or_else(|| hints.curve.and_then(curve));
    let montgomery = curve(name).filter(|it| it.starts_with('X') || it.starts_with("Ed"));
    if elliptic {
        // Without its curve, it is still a key that a large quantum computer breaks.
        let family = match () {
            () if all.contains("ECDH") => "ECDH",
            () if all.contains("ECDSA") => "ECDSA",
            () => "EC",
        };
        add(named_curve.unwrap_or(family), Sort::Public);
    } else if let Some(known) = montgomery {
        add(known, Sort::Public);
    } else if starts("RSA") {
        add(&sized("RSA"), Sort::Public);
    } else if has("DSA") || has("DSS") {
        add("DSA", Sort::Public);
    } else if has("DH") || has("DHE") || has("FFDH") || starts("DIFFIE") {
        add(&sized("DH"), Sort::Public);
    } else if let Some(known) = named_curve.filter(|_| words.len() <= 2) {
        add(known, Sort::Public);
    }

    let size = || {
        let sizes = ["128", "192", "256"];
        let written = sizes.into_iter().find(|size| {
            all.contains(&format!("AES{size}")) || all.contains(&format!("CAMELLIA{size}"))
        });
        written.or_else(|| sizes.into_iter().find(|size| hints.size == Some(*size)))
    };
    let mode = || {
        let stated = hints.mode.map(str::to_ascii_uppercase);
        let modes = ["GCM", "CBC", "CTR"];
        modes
            .into_iter()
            .find(|mode| all.contains(mode) || stated.as_deref() == Some(*mode))
    };
    if starts("AES") {
        // The rules know these modes. Another one keeps the size, which is what counts.
        let known = match (size(), mode()) {
            (Some(size), Some(mode)) if (size, mode) != ("192", "GCM") => {
                format!("AES-{size}-{mode}")
            }
            (Some(size), _) => format!("AES-{size}"),
            (None, _) => "AES".to_owned(),
        };
        add(&known, Sort::Cipher);
    } else if starts("CAMELLIA") {
        match size().filter(|size| *size != "192") {
            Some(size) => add(&format!("Camellia-{size}-CBC"), Sort::Cipher),
            None => return Vec::new(),
        }
    } else if all.contains("CHACHA20") {
        add("ChaCha20-Poly1305", Sort::Cipher);
    } else if all.contains("3DES") || all.contains("DESEDE") || all.contains("TRIPLEDES") {
        add("3DES", Sort::Cipher);
    } else if has("DES") {
        add("DES", Sort::Cipher);
    } else if starts("RC4") || starts("ARCFOUR") {
        add("RC4", Sort::Cipher);
    } else if starts("RC2") {
        add("RC2", Sort::Cipher);
    } else if starts("BLOWFISH") {
        add("Blowfish", Sort::Cipher);
    } else if has("IDEA") {
        add("IDEA", Sort::Cipher);
    }

    for (spelling, known) in HASHES {
        if all.contains(spelling) {
            add(known, Sort::Hash);
        }
    }
    found
}
