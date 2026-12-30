//! The weak algorithms that a library is imported for.
//!
//! An import is a use: the line that calls it can have another name, or be in another file. It is
//! told only when nothing else in the file shows the same algorithm.

use crate::model::Role;

/// The algorithm of a name of a library, whatever its case: "ARC4", "TripleDES", "md5", "des-ede3-cbc".
/// Only for what is weak, or weak by what it protects.
pub fn weak(name: &str) -> Option<(&'static str, Role)> {
    use Role::{Encryption, Hash, Signature};
    let is_wanted = |c: &char| c.is_ascii_alphanumeric();
    let name: String = name.chars().filter(is_wanted).take(40).collect();
    let name = name.to_ascii_lowercase();
    // "des-ede3-cbc" and "rc4-40" say how the cipher is used.
    let starts = |start: &str| name.starts_with(start);
    Some(match name.as_str() {
        "md2" => ("MD2", Hash),
        "md4" => ("MD4", Hash),
        "md5" | "hmacmd5" | "md5hash" => ("MD5", Hash),
        "sha" | "sha1" | "hmacsha1" => ("SHA-1", Hash),
        "ripemd" | "ripemd160" | "rmd160" | "ripemd160hash" => ("RIPEMD-160", Hash),
        "dsa" => ("DSA", Signature),
        _ if starts("arc4") || starts("rc4") || starts("arcfour") => ("RC4", Encryption),
        _ if starts("des3") || starts("desede3") || starts("tripledes") || starts("3des") => {
            ("3DES", Encryption)
        }
        "des" | "desjs" | "descbc" | "desecb" | "descfb" | "desofb" => ("DES", Encryption),
        _ if starts("arc2") || starts("rc2") => ("RC2", Encryption),
        "bf" | "bfcbc" | "bfecb" | "bfcfb" | "bfofb" | "blowfish" => ("Blowfish", Encryption),
        "cast" | "cast5" | "cast128" | "castcbc" | "cast5cbc" => ("CAST-128", Encryption),
        "idea" | "ideacbc" | "ideaecb" => ("IDEA", Encryption),
        _ => return None,
    })
}

/// The name in the path of an import: "crypto/rc4", "golang.org/x/crypto/md4", "crypto-js/md5",
/// "js-sha1". None for a file or a package of the project, such as "./md5": it is read by itself.
pub fn of_import(path: &str) -> Option<(&'static str, Role)> {
    const OWNERS: [&str; 4] = ["crypto/", "golang.org/x/crypto/", "crypto-js/", "@noble/"];
    let is_known = OWNERS.iter().any(|owner| path.starts_with(owner));
    if path.contains('/') && !is_known {
        return None;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    let name = name.trim_end_matches(".js");
    let name = ["js-", "blueimp-", "spark-", "node-"]
        .iter()
        .find_map(|start| name.strip_prefix(start))
        .unwrap_or(name);
    weak(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_of_a_library() {
        for (name, expected) in [
            ("ARC4", "RC4"),
            ("rc4-40", "RC4"),
            ("TripleDES", "3DES"),
            ("DES3", "3DES"),
            ("des-ede3-cbc", "3DES"),
            ("des-cbc", "DES"),
            ("bf-cbc", "Blowfish"),
            ("SHA", "SHA-1"),
        ] {
            assert_eq!(weak(name).map(|found| found.0), Some(expected), "{name}");
        }
        for name in [
            "AES",
            "sha256",
            "SHA3-256",
            "description",
            "castle",
            "design",
        ] {
            assert_eq!(weak(name), None, "{name}");
        }
    }

    #[test]
    fn the_path_of_an_import() {
        for (path, expected) in [
            ("crypto/rc4", Some("RC4")),
            ("golang.org/x/crypto/md4", Some("MD4")),
            ("crypto-js/md5", Some("MD5")),
            ("js-sha1", Some("SHA-1")),
            ("des.js", Some("DES")),
            ("crypto/sha256", None),
            ("./md5", None),
        ] {
            assert_eq!(of_import(path).map(|found| found.0), expected, "{path}");
        }
    }
}
