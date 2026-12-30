//! From the names and numbers of the protocols to the names of our rules.
//!
//! The numbers come from IANA: https://www.iana.org/assignments/tls-parameters and
//! https://www.iana.org/assignments/ssh-parameters

use crate::model::Role;

/// What a name of a protocol is made of: `ssh-rsa` is RSA, and a signature with SHA-1.
pub type Parts = Vec<(String, Role)>;

fn part(algorithm: impl Into<String>, role: Role) -> (String, Role) {
    (algorithm.into(), role)
}

// --- TLS -----------------------------------------------------------------------------------------

/// Without the obsolete Kyber draft: a client of today cannot use it.
pub const POST_QUANTUM_GROUPS: [u16; 7] = [0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202, 0x0200, 0x11EE];
pub const OLDER_GROUPS: [u16; 10] = [
    0x001D, 0x0017, 0x0018, 0x0019, 0x001E, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104,
];

/// The name in our rules, and the one of IANA.
pub fn group(number: u16) -> Option<(&'static str, &'static str)> {
    Some(match number {
        0x0016 => ("secp256k1", "secp256k1"),
        0x0017 => ("P-256", "secp256r1"),
        0x0018 => ("P-384", "secp384r1"),
        0x0019 => ("P-521", "secp521r1"),
        0x001A => ("brainpoolP256r1", "brainpoolP256r1"),
        0x001B => ("brainpoolP384r1", "brainpoolP384r1"),
        0x001C => ("brainpoolP512r1", "brainpoolP512r1"),
        0x001D => ("X25519", "x25519"),
        0x001E => ("X448", "x448"),
        0x0100 => ("DH-2048", "ffdhe2048"),
        0x0101 => ("DH-3072", "ffdhe3072"),
        0x0102 => ("DH-4096", "ffdhe4096"),
        0x0103 => ("DH-6144", "ffdhe6144"),
        0x0104 => ("DH-8192", "ffdhe8192"),
        0x0200 => ("ML-KEM-512", "MLKEM512"),
        0x0201 => ("ML-KEM-768", "MLKEM768"),
        0x0202 => ("ML-KEM-1024", "MLKEM1024"),
        0x11EB => ("SecP256r1MLKEM768", "SecP256r1MLKEM768"),
        0x11EC => ("X25519MLKEM768", "X25519MLKEM768"),
        0x11ED => ("SecP384r1MLKEM1024", "SecP384r1MLKEM1024"),
        0x11EE => ("curveSM2MLKEM768", "curveSM2MLKEM768"),
        _ => return None,
    })
}

pub fn version(number: u16) -> Option<&'static str> {
    Some(match number {
        0x0002 => "SSL 2.0",
        0x0300 => "SSL 3.0",
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => return None,
    })
}

pub const TLS13_SUITES: [(u16, &str); 3] = [
    (0x1301, "TLS_AES_128_GCM_SHA256"),
    (0x1302, "TLS_AES_256_GCM_SHA384"),
    (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
];

/// What clients of today and of ten years ago offer in TLS 1.2, the best first.
pub const USUAL_SUITES: [(u16, &str); 27] = [
    (0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
    (0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"),
    (0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
    (0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
    (0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"),
    (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
    (0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
];

/// What nobody should accept any more. The most common first: an answer names one suite only.
pub const WEAK_SUITES: [(u16, &str); 50] = [
    (0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
    (0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"),
    (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
    (0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
    (0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA"),
    (0x0009, "TLS_RSA_WITH_DES_CBC_SHA"),
    (0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA"),
    (0x0012, "TLS_DHE_DSS_WITH_DES_CBC_SHA"),
    (0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0011, "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"),
    (0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"),
    (0xC010, "TLS_ECDHE_RSA_WITH_NULL_SHA"),
    (0xC006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA"),
    (0x003B, "TLS_RSA_WITH_NULL_SHA256"),
    (0x0002, "TLS_RSA_WITH_NULL_SHA"),
    (0x0001, "TLS_RSA_WITH_NULL_MD5"),
    (0x00A7, "TLS_DH_anon_WITH_AES_256_GCM_SHA384"),
    (0x00A6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256"),
    (0x006D, "TLS_DH_anon_WITH_AES_256_CBC_SHA256"),
    (0x006C, "TLS_DH_anon_WITH_AES_128_CBC_SHA256"),
    (0x003A, "TLS_DH_anon_WITH_AES_256_CBC_SHA"),
    (0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA"),
    (0x0089, "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA"),
    (0x0046, "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA"),
    (0x009B, "TLS_DH_anon_WITH_SEED_CBC_SHA"),
    (0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA"),
    (0x001A, "TLS_DH_anon_WITH_DES_CBC_SHA"),
    (0x0018, "TLS_DH_anon_WITH_RC4_128_MD5"),
    (0x0019, "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0017, "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5"),
    (0xC019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA"),
    (0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"),
    (0xC017, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA"),
    (0xC016, "TLS_ECDH_anon_WITH_RC4_128_SHA"),
    (0xC015, "TLS_ECDH_anon_WITH_NULL_SHA"),
    (0xC00D, "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC003, "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC00C, "TLS_ECDH_RSA_WITH_RC4_128_SHA"),
    (0xC002, "TLS_ECDH_ECDSA_WITH_RC4_128_SHA"),
    (0xC00B, "TLS_ECDH_RSA_WITH_NULL_SHA"),
    (0xC001, "TLS_ECDH_ECDSA_WITH_NULL_SHA"),
    (0x0010, "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x000D, "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA"),
    (0x0007, "TLS_RSA_WITH_IDEA_CBC_SHA"),
];

/// The name of a suite that ciphound offers. A server can only choose one of these.
pub fn suite(number: u16) -> Option<&'static str> {
    let mut all = TLS13_SUITES.iter().chain(&USUAL_SUITES).chain(&WEAK_SUITES);
    all.find(|(known, _)| *known == number)
        .map(|(_, name)| *name)
}

/// How a suite agrees on a key. It says how to read the message that follows the certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agreement {
    /// TLS 1.3: the suite does not say it.
    Apart,
    Curve,
    FiniteField,
    /// The client encrypts the key with the RSA key of the certificate.
    Rsa,
    /// The key is in the certificate.
    Static,
}

pub fn agreement(suite: &str) -> Agreement {
    let agreement = suite.split("_WITH_").next().unwrap_or("");
    if !suite.contains("_WITH_") {
        Agreement::Apart
    } else if agreement.starts_with("TLS_ECDHE_") || agreement.starts_with("TLS_ECDH_anon") {
        Agreement::Curve
    } else if agreement.starts_with("TLS_DHE_") || agreement.starts_with("TLS_DH_anon") {
        Agreement::FiniteField
    } else if agreement.starts_with("TLS_RSA") {
        Agreement::Rsa
    } else {
        Agreement::Static
    }
}

/// The encryption of a suite, and what is missing in it.
pub fn suite_parts(suite: &str) -> Parts {
    let rest = suite.split("_WITH_").last().unwrap_or(suite);
    let rest = rest.strip_prefix("TLS_").unwrap_or(rest);
    let encryption = match rest.rsplit_once('_') {
        Some((cipher, _)) => match cipher {
            "AES_128_GCM" => "AES-128-GCM",
            "AES_256_GCM" => "AES-256-GCM",
            "CHACHA20_POLY1305" => "ChaCha20-Poly1305",
            "AES_128_CBC" => "AES-128-CBC",
            "AES_256_CBC" => "AES-256-CBC",
            "CAMELLIA_128_CBC" => "Camellia-128-CBC",
            "CAMELLIA_256_CBC" => "Camellia-256-CBC",
            "SEED_CBC" => "SEED",
            "IDEA_CBC" => "IDEA",
            "3DES_EDE_CBC" => "3DES",
            "DES_CBC" | "DES40_CBC" => "DES",
            "RC4_128" | "RC4_40" => "RC4",
            "RC2_CBC_40" => "RC2",
            "NULL" => "NULL",
            other => other,
        },
        None => rest,
    };
    let mut parts = vec![part(encryption, Role::Encryption)];
    if suite.contains("_anon_") {
        parts.push(part("anonymous", Role::Signature));
    }
    if suite.contains("_EXPORT_") {
        parts.push(part("export", Role::Encryption));
    }
    parts
}

// --- SSH -----------------------------------------------------------------------------------------

/// Both sides count their messages from the start: it repairs the Terrapin flaw.
pub const STRICT: &str = "strict key exchange";

/// These are in the lists of key exchanges, and say nothing about cryptography.
pub fn is_marker(name: &str) -> bool {
    name.starts_with("ext-info-")
        || name.starts_with("kexguess2@")
        || name.starts_with("kex-strict-c")
}

/// The name of SSH in "ssh-rsa in: HostKeyAlgorithms ssh-rsa", as `files::ssh` writes it.
pub fn first_word(written: &str) -> &str {
    written.split(' ').next().unwrap_or(written)
}

/// Is this file for a server of SSH? "/etc/ssh/sshd_config.d/50-us.conf"
pub fn is_sshd(path: &str) -> bool {
    let mut parts = path.rsplit('/');
    let is_it = |part: Option<&str>| part.is_some_and(|part| part.contains("sshd"));
    is_it(parts.next()) || parts.next() == Some("sshd_config.d")
}

/// None when ciphound does not know it: the report then says so.
pub fn ssh_key_exchange(name: &str) -> Option<Parts> {
    use Role::KeyExchange;
    let one = |algorithm: &str| Some(vec![part(algorithm, KeyExchange)]);
    let with_sha1 = |algorithm: &str| {
        let sha1 = part("SHA-1", KeyExchange);
        Some(vec![part(algorithm, KeyExchange), sha1])
    };
    // Kerberos: the same exchanges, then the name of a mechanism.
    let name = match name.strip_prefix("gss-") {
        Some(rest) => rest.rsplit_once('-').map_or(rest, |(known, _)| known),
        None => name,
    };
    match name {
        "kex-strict-s-v00@openssh.com" | "kex-strict-s" => Some(vec![part(STRICT, Role::Protocol)]),
        "mlkem768x25519-sha256" => one("X25519MLKEM768"),
        "mlkem768nistp256-sha256" => one("SecP256r1MLKEM768"),
        "mlkem1024nistp384-sha384" => one("SecP384r1MLKEM1024"),
        "mlkem512-sha256" => one("ML-KEM-512"),
        "mlkem768-sha256" => one("ML-KEM-768"),
        "mlkem1024-sha384" => one("ML-KEM-1024"),
        "sntrup761x25519-sha512" | "sntrup761x25519-sha512@openssh.com" => one("sntrup761x25519"),
        "curve25519-sha256" | "curve25519-sha256@libssh.org" => one("X25519"),
        "curve448-sha512" => one("X448"),
        "ecdh-sha2-nistp256" | "nistp256-sha256" => one("P-256"),
        "ecdh-sha2-nistp384" | "nistp384-sha384" => one("P-384"),
        "ecdh-sha2-nistp521" | "nistp521-sha512" => one("P-521"),
        "ecdh-sha2-1.3.132.0.10" => one("secp256k1"),
        "diffie-hellman-group1-sha1" | "group1-sha1" => with_sha1("DH-1024"),
        "diffie-hellman-group14-sha1" | "group14-sha1" => with_sha1("DH-2048"),
        "diffie-hellman-group-exchange-sha1" | "gex-sha1" => with_sha1("DH"),
        "diffie-hellman-group14-sha256" | "group14-sha256" => one("DH-2048"),
        "diffie-hellman-group14-sha256@ssh.com" => one("DH-2048"),
        "diffie-hellman-group15-sha512" | "group15-sha512" => one("DH-3072"),
        "diffie-hellman-group16-sha512" | "group16-sha512" => one("DH-4096"),
        "diffie-hellman-group17-sha512" | "group17-sha512" => one("DH-6144"),
        "diffie-hellman-group18-sha512" | "group18-sha512" => one("DH-8192"),
        "diffie-hellman-group-exchange-sha256" => one("DH"),
        "rsa1024-sha1" => with_sha1("RSA-1024"),
        "rsa2048-sha256" => one("RSA-2048"),
        _ => None,
    }
}

pub fn ssh_host_key(name: &str) -> Option<Parts> {
    use Role::Signature;
    let one = |algorithm: &str| Some(vec![part(algorithm, Signature)]);
    // A certificate holds the same key.
    let name = name
        .strip_suffix("-cert-v01@openssh.com")
        .or_else(|| name.strip_suffix("-cert-v00@openssh.com"))
        .or_else(|| name.strip_suffix("-cert"))
        .or_else(|| name.strip_suffix("@openssh.com"))
        .unwrap_or(name);
    let name = name.strip_prefix("sk-").unwrap_or(name);
    let name = name.strip_prefix("webauthn-sk-").unwrap_or(name);
    match name {
        "ssh-ed25519" => one("Ed25519"),
        "ssh-ed448" => one("Ed448"),
        "ecdsa-sha2-nistp256" | "x509v3-ecdsa-sha2-nistp256" => one("P-256"),
        "ecdsa-sha2-nistp384" | "x509v3-ecdsa-sha2-nistp384" => one("P-384"),
        "ecdsa-sha2-nistp521" | "x509v3-ecdsa-sha2-nistp521" => one("P-521"),
        // The size of the key is not in the lists.
        "rsa-sha2-256" | "rsa-sha2-512" | "x509v3-rsa2048-sha256" => one("RSA"),
        "ssh-rsa" | "x509v3-ssh-rsa" | "x509v3-sign-rsa" => {
            Some(vec![part("RSA", Signature), part("SHA-1", Signature)])
        }
        "ssh-dss" | "x509v3-ssh-dss" | "x509v3-sign-dss" => one("DSA"),
        "ssh-mldsa44-ed25519" => one("ML-DSA-44"),
        "ssh-mldsa87-p384" => one("ML-DSA-87"),
        "ssh-mldsa-44" => one("ML-DSA-44"),
        "ssh-mldsa-65" => one("ML-DSA-65"),
        "ssh-mldsa-87" => one("ML-DSA-87"),
        _ => None,
    }
}

pub fn ssh_cipher(name: &str) -> Option<Parts> {
    let short = name.split('@').next().unwrap_or(name);
    let algorithm = match short {
        "chacha20-poly1305" => "ChaCha20-Poly1305",
        "aes128-gcm" | "AEAD_AES_128_GCM" => "AES-128-GCM",
        "aes256-gcm" | "AEAD_AES_256_GCM" => "AES-256-GCM",
        "aes128-ctr" => "AES-128-CTR",
        "aes192-ctr" => "AES-192-CTR",
        "aes256-ctr" => "AES-256-CTR",
        "aes128-cbc" => "AES-128-CBC",
        "aes192-cbc" => "AES-192-CBC",
        "aes256-cbc" | "rijndael-cbc" => "AES-256-CBC",
        "3des-cbc" | "3des-ctr" => "3DES",
        "des-cbc" => "DES",
        "arcfour" | "arcfour128" | "arcfour256" => "RC4",
        "blowfish-cbc" | "blowfish-ctr" => "Blowfish",
        "cast128-cbc" | "cast128-ctr" => "CAST-128",
        "idea-cbc" | "idea-ctr" => "IDEA",
        "none" => "NULL",
        _ => return None,
    };
    Some(vec![part(algorithm, Role::Encryption)])
}

pub fn ssh_mac(name: &str) -> Option<Parts> {
    let short = name.split('@').next().unwrap_or(name);
    let short = short.strip_suffix("-etm").unwrap_or(short);
    let algorithm = match short {
        "hmac-sha2-256" | "hmac-sha256" | "hmac-sha2-256-96" => "SHA-256",
        "hmac-sha2-512" | "hmac-sha512" | "hmac-sha2-512-96" => "SHA-512",
        "hmac-sha1" | "hmac-sha1-96" => "SHA-1",
        "hmac-md5" | "hmac-md5-96" => "MD5",
        "hmac-ripemd160" | "hmac-ripemd" => "RIPEMD-160",
        "umac-64" => "UMAC-64",
        "umac-128" => "UMAC-128",
        "AEAD_AES_128_GCM" => "AES-128-GCM",
        "AEAD_AES_256_GCM" => "AES-256-GCM",
        "none" => "NULL",
        _ => return None,
    };
    Some(vec![part(algorithm, Role::Hash)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_suite_is_in_one_list_only() {
        let all = TLS13_SUITES.iter().chain(&USUAL_SUITES).chain(&WEAK_SUITES);
        let mut numbers: Vec<u16> = all.map(|(number, _)| *number).collect();
        let count = numbers.len();
        numbers.sort_unstable();
        numbers.dedup();
        assert_eq!(numbers.len(), count);
    }

    #[test]
    fn the_parts_of_a_suite() {
        let words = |suite: &str| {
            let parts = suite_parts(suite).into_iter();
            parts.map(|(name, _)| name).collect::<Vec<_>>().join(" ")
        };
        for (suite, expected) in [
            ("TLS_AES_128_GCM_SHA256", "AES-128-GCM"),
            ("TLS_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305"),
            ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "AES-256-CBC"),
            ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "3DES"),
            ("TLS_RSA_WITH_NULL_SHA256", "NULL"),
            ("TLS_DH_anon_WITH_AES_128_CBC_SHA", "AES-128-CBC anonymous"),
            ("TLS_DH_anon_EXPORT_WITH_RC4_40_MD5", "RC4 anonymous export"),
        ] {
            assert_eq!(words(suite), expected);
        }
        // Nothing keeps the spelling of IANA: every suite was understood.
        for (_, suite) in USUAL_SUITES.iter().chain(&WEAK_SUITES) {
            assert!(!words(suite).contains('_'), "{suite}");
        }
    }

    #[test]
    fn how_a_suite_agrees_on_a_key() {
        for (suite, expected) in [
            ("TLS_AES_128_GCM_SHA256", Agreement::Apart),
            ("TLS_ECDHE_RSA_WITH_RC4_128_SHA", Agreement::Curve),
            ("TLS_ECDH_anon_WITH_NULL_SHA", Agreement::Curve),
            (
                "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
                Agreement::FiniteField,
            ),
            ("TLS_DH_anon_WITH_AES_128_CBC_SHA", Agreement::FiniteField),
            ("TLS_RSA_EXPORT_WITH_RC4_40_MD5", Agreement::Rsa),
            ("TLS_ECDH_RSA_WITH_RC4_128_SHA", Agreement::Static),
            ("TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA", Agreement::Static),
        ] {
            assert_eq!(agreement(suite), expected, "{suite}");
        }
    }

    #[test]
    fn names_of_ssh() {
        let first = |parts: Option<Parts>| parts.map(|parts| parts[0].0.clone());
        for (name, expected) in [
            ("curve25519-sha256@libssh.org", "X25519"),
            ("gss-group14-sha256-toWM5Slw5Ew8Mqkay+al2g==", "DH-2048"),
            ("gss-nistp256-sha256-toWM5Slw5Ew8Mqkay+al2g==", "P-256"),
        ] {
            assert_eq!(first(ssh_key_exchange(name)).as_deref(), Some(expected));
        }
        for (name, expected) in [
            ("sk-ssh-ed25519-cert-v01@openssh.com", "Ed25519"),
            ("sk-ecdsa-sha2-nistp256@openssh.com", "P-256"),
            ("webauthn-sk-ecdsa-sha2-nistp256@openssh.com", "P-256"),
            ("rsa-sha2-512-cert-v01@openssh.com", "RSA"),
        ] {
            assert_eq!(first(ssh_host_key(name)).as_deref(), Some(expected));
        }
        assert_eq!(
            first(ssh_cipher("aes256-gcm@openssh.com")).as_deref(),
            Some("AES-256-GCM")
        );
        assert_eq!(
            first(ssh_mac("umac-64-etm@openssh.com")).as_deref(),
            Some("UMAC-64")
        );
        assert_eq!(ssh_host_key("ssh-rsa").map(|parts| parts.len()), Some(2));
        assert_eq!(
            ssh_key_exchange("frodokem-1344-aes-sha512@example.org"),
            None
        );
        assert_eq!(
            first(ssh_key_exchange("kex-strict-s-v00@openssh.com")).as_deref(),
            Some(STRICT)
        );
        assert!(is_marker("ext-info-s") && !is_marker("curve25519-sha256"));
    }
}
