//! Which files ciphound does not read, and which of them can hide something.
//!
//! A picture and a text for people say nothing about cryptography. The others are opened: when one
//! names cryptography, and ciphound does not read this kind of file, the report says so.

use std::path::Path;

/// Made by a tool, for this machine only: never opened. The notes name them.
pub(super) const MADE: [&str; 17] = [
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".terraform",
    ".tox",
    ".gradle",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".astro",
    ".wrangler",
    ".turbo",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
];

/// The code of others, or what a tool built. When git ignores the folder, it is as those of `MADE`.
/// When it is a part of the project, its settings are read, and its code is said to be not read.
pub(super) const OF_OTHERS: [&str; 5] = ["vendor", "third_party", "target", "dist", "build"];

/// The folders of tests. Their weak settings and old certificates are there on purpose.
const TESTS: [&str; 5] = ["tests", "test", "__tests__", "spec", "testdata"];
/// Next to one of these, or in one of the others, "test" is a place where the project runs.
const PLACES: [&str; 17] = [
    "prod",
    "production",
    "preprod",
    "staging",
    "stage",
    "dev",
    "development",
    "qa",
    "uat",
    "live",
    "base",
    "acceptance",
    "integration",
    "sandbox",
    "demo",
    "int",
    "acc",
];
const OF_PLACES: [&str; 10] = [
    "overlays",
    "environments",
    "environment",
    "envs",
    "env",
    "inventories",
    "inventory",
    "clusters",
    "stages",
    "deploy",
];

/// Is this a folder of tests? In "k8s/overlays/test", it is not one.
pub(super) fn is_tests(name: &str, parent: &str, next_to_it: &[&str]) -> bool {
    TESTS.contains(&name)
        && !OF_PLACES.contains(&parent)
        && !next_to_it.iter().any(|other| PLACES.contains(other))
}

/// "test_login.py", "login_test.go", "login.test.ts", "login.spec.js".
pub(super) fn is_test(path: &Path) -> bool {
    let (Some(stem), Some(ending)) = (path.file_stem(), path.extension()) else {
        return false;
    };
    let (stem, ending) = (stem.to_string_lossy(), ending.to_string_lossy());
    match ending.as_ref() {
        "py" => stem.starts_with("test_"),
        "go" => stem.ends_with("_test"),
        _ if crate::look::code::is_code(path) => stem.ends_with(".test") || stem.ends_with(".spec"),
        _ => false,
    }
}

/// The languages that ciphound cannot read, by the end of the name.
const LANGUAGES: [(&str, &[&str]); 29] = [
    ("Java", &["java"]),
    ("Kotlin", &["kt", "kts"]),
    ("Scala", &["scala"]),
    ("Groovy", &["groovy", "gradle"]),
    ("Clojure", &["clj", "cljs"]),
    ("C#", &["cs"]),
    ("F#", &["fs"]),
    ("Visual Basic", &["vb"]),
    ("Ruby", &["rb"]),
    ("PHP", &["php"]),
    ("C or C++", &["c", "cc", "cpp", "cxx", "h", "hpp"]),
    ("Objective-C", &["m", "mm"]),
    ("Rust", &["rs"]),
    ("Swift", &["swift"]),
    ("Zig", &["zig"]),
    ("Dart", &["dart"]),
    ("Vue", &["vue"]),
    ("Svelte", &["svelte"]),
    ("Astro", &["astro"]),
    ("Lua", &["lua"]),
    ("Perl", &["pl", "pm"]),
    ("Elixir", &["ex", "exs"]),
    ("Erlang", &["erl", "hrl"]),
    ("Haskell", &["hs"]),
    ("Nix", &["nix"]),
    ("SQL", &["sql"]),
    ("shell scripts", &["sh", "bash", "zsh", "ksh", "fish"]),
    ("PowerShell", &["ps1", "psm1"]),
    ("batch files", &["bat", "cmd"]),
];

/// The language of a file that ciphound does not read. `first` is its first line.
pub(super) fn unread_language(name: &str, first: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if ["dockerfile", "containerfile"].iter().any(|it| {
        lower == *it || lower.starts_with(&format!("{it}.")) || lower.ends_with(&format!(".{it}"))
    }) {
        return Some("Dockerfiles");
    }
    let ending = lower.rsplit_once('.').map_or("", |(_, ending)| ending);
    let mut languages = LANGUAGES.iter();
    if let Some((name, _)) = languages.find(|(_, endings)| endings.contains(&ending)) {
        return Some(name);
    }
    // A script without an ending names its program: "#!/bin/sh".
    let program = first.strip_prefix("#!")?;
    let is = |names: &[&str]| names.iter().any(|name| program.contains(name));
    match () {
        () if is(&["perl"]) => Some("Perl"),
        () if is(&["ruby"]) => Some("Ruby"),
        () if is(&["php"]) => Some("PHP"),
        () if is(&["lua"]) => Some("Lua"),
        () if is(&["sh"]) => Some("shell scripts"),
        () => None,
    }
}

/// The ending of the code of a script that names its program on its first line.
pub(super) fn code_of_script(first: &str) -> Option<&'static str> {
    let program = first.strip_prefix("#!")?;
    if program.contains("python") {
        return Some("py");
    }
    program.contains("node").then_some("js")
}

/// Pictures, sounds and letters: nothing of them is opened.
const MEDIA: [&str; 34] = [
    "png", "jpg", "jpeg", "gif", "webp", "avif", "heic", "ico", "icns", "bmp", "tif", "tiff",
    "svg", "psd", "ai", "fig", "sketch", "woff", "woff2", "ttf", "otf", "eot", "mp3", "mp4", "m4a",
    "m4v", "wav", "ogg", "flac", "mov", "avi", "webm", "pdf", "ds_store",
];
/// Texts for people, and the look of a page.
const PROSE: [&str; 19] = [
    "md", "markdown", "mdx", "rst", "txt", "adoc", "asciidoc", "tex", "css", "scss", "sass",
    "less", "html", "htm", "xhtml", "po", "pot", "map", "patch",
];
/// Names of files that say what a project is, what git does, or which libraries it has.
const PLAIN: [&str; 41] = [
    "license",
    "licence",
    "copying",
    "notice",
    "readme",
    "changelog",
    "changes",
    "authors",
    "contributors",
    "codeowners",
    "maintainers",
    "version",
    "mime.types",
    ".gitignore",
    ".gitattributes",
    ".gitmodules",
    ".gitkeep",
    ".keep",
    ".mailmap",
    ".dockerignore",
    ".npmignore",
    ".eslintignore",
    ".prettierignore",
    ".helmignore",
    ".editorconfig",
    super::IGNORE,
    crate::report::lock::NAME,
    "cargo.toml",
    "go.mod",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "cargo.lock",
    "go.sum",
    "poetry.lock",
    "uv.lock",
    "pipfile.lock",
    "composer.lock",
    "gemfile.lock",
];

fn ending(name: &str) -> String {
    let ending = name.rsplit_once('.').map_or("", |(_, ending)| ending);
    ending.to_ascii_lowercase()
}

/// Data that a program writes: a block of nginx in it is only quoted.
pub(super) fn is_data(ending: &str) -> bool {
    [
        "json", "jsonl", "ndjson", "ipynb", "csv", "tsv", "xml", "plist", "log",
    ]
    .contains(&ending)
}

pub(super) fn is_media(name: &str) -> bool {
    MEDIA.contains(&ending(name).as_str())
}

pub(super) fn is_prose(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    // "LICENSE-APACHE" and "README.fr"
    let starts = ["license", "licence", "copying", "readme", "changelog"];
    PROSE.contains(&ending(name).as_str())
        || PLAIN.contains(&lower.as_str())
        || starts.iter().any(|start| {
            let rest = lower.strip_prefix(start);
            rest.is_some_and(|rest| rest.starts_with(['-', '.', '_']))
        })
}

/// A template or a copy has the name of the file that it becomes: "nginx.conf.j2".
pub(super) fn without_template(path: &str) -> &str {
    const ENDINGS: [&str; 15] = [
        ".j2",
        ".jinja",
        ".jinja2",
        ".tmpl",
        ".tpl",
        ".template",
        ".erb",
        ".gotmpl",
        ".dist",
        ".example",
        ".sample",
        ".default",
        ".bak",
        ".old",
        ".orig",
    ];
    let mut path = path;
    while let Some(rest) = ENDINGS.iter().find_map(|end| path.strip_suffix(end)) {
        // "shop.example" is a name of its own.
        let file = rest.rsplit('/').next().unwrap_or(rest);
        if !file.trim_start_matches('.').contains('.') && file != "sshd_config" {
            break;
        }
        path = rest;
    }
    path
}

/// These start a word of cryptography, and the others are the whole word.
const STARTS: [&str; 14] = [
    "ssl",
    "tls",
    "cipher",
    "openssl",
    "gnutls",
    "boringssl",
    "libressl",
    "wolfssl",
    "mbedtls",
    "rustls",
    "x509",
    "keystore",
    "seclevel",
    "secp",
];
const WHOLE: [&str; 27] = [
    "rsa",
    "dsa",
    "ecdsa",
    "ecdh",
    "ecdhe",
    "dhe",
    "ed25519",
    "x25519",
    "md5",
    "sha1",
    "rc4",
    "arc4",
    "3des",
    "des3",
    "aes",
    "certificate",
    "certificates",
    "truststore",
    "kexalgorithms",
    "hostkeyalgorithms",
    // The signatures of a token.
    "rs256",
    "rs384",
    "rs512",
    "ps256",
    "es256",
    "es384",
    "es512",
];

/// Only in code: in settings, "encryption: true" says nothing about how.
const STARTS_IN_CODE: [&str; 9] = [
    "crypt",
    "mcrypt",
    "encrypt",
    "decrypt",
    "hmac",
    "jwt",
    "jose",
    "curve25519",
    "evp",
];
/// Several words that mean cryptography only together, anywhere in a name: "setHostnameVerifier".
const TOGETHER_IN_CODE: [&str; 8] = [
    "messagedigest",
    "keypair",
    "keyagreement",
    "keygenerator",
    "secretkeyspec",
    "secretkeyfactory",
    "hostnameverifier",
    "tripledes",
];
/// The crates and the types of Rust and Swift.
const WHOLE_IN_CODE: [&str; 4] = ["p256", "p384", "p521", "k256"];

/// The first word of cryptography in a text, and its line. "minTlsVersion" and "SSL_MODE" have one,
/// and "classList" has none.
pub(super) fn named(text: &str, is_code: bool) -> Option<(&'static str, usize)> {
    let (starts, whole, together): (&[&str], &[&str], &[&str]) = match is_code {
        true => (&STARTS_IN_CODE, &WHOLE_IN_CODE, &TOGETHER_IN_CODE),
        false => (&[], &[], &[]),
    };
    let known = |word: &str| {
        let start = STARTS
            .iter()
            .chain(starts)
            .find(|it| word.starts_with(**it));
        start.or_else(|| WHOLE.iter().chain(whole).find(|it| word == **it))
    };
    text.lines().enumerate().find_map(|(index, line)| {
        let mut before = "";
        let word = line
            .split(|c: char| !c.is_ascii_alphanumeric())
            .find_map(|run| {
                // "SHA-1" is two words, and the "sha" of a commit has no number.
                if run == "1" && before.eq_ignore_ascii_case("sha") {
                    return Some(&"sha1");
                }
                before = run;
                // Longer ones are data, and not words.
                if !(2..=40).contains(&run.len()) {
                    return None;
                }
                let lower = run.to_ascii_lowercase();
                let found = parts(run).iter().find_map(|word| known(word));
                found.or_else(|| together.iter().find(|it| lower.contains(**it)))
            });
        word.map(|word| (*word, index + 1))
    })
}

/// The words that are written together, and the whole. "minTlsVersion" has "tls", "RSAPublicKey" has
/// "rsa", and "TLSv1" is one: nothing says where a word in capitals ends, so both ways are tried.
fn parts(run: &str) -> Vec<String> {
    let bytes = run.as_bytes();
    let is = |at: usize, what: fn(&u8) -> bool| bytes.get(at).is_some_and(what);
    let is_start =
        |at: usize| is(at, u8::is_ascii_uppercase) && !is(at - 1, u8::is_ascii_uppercase);
    let is_last_capital =
        |at: usize| is(at, u8::is_ascii_uppercase) && is(at + 1, u8::is_ascii_lowercase);
    let cut = |is_start: &dyn Fn(usize) -> bool| {
        let starts: Vec<usize> = [0]
            .into_iter()
            .chain((1..run.len()).filter(|at| is_start(*at)))
            .collect();
        let ends = starts.iter().skip(1).copied().chain([run.len()]);
        let parts = starts
            .iter()
            .zip(ends)
            .filter_map(|(from, to)| run.get(*from..to));
        parts.map(str::to_ascii_lowercase).collect::<Vec<String>>()
    };
    let mut parts = cut(&is_start);
    parts.extend(cut(&|at| is_start(at) || is_last_capital(at)));
    parts.push(run.to_ascii_lowercase());
    parts
}

/// Does a setting start with one of these words? One line can hold a whole block:
/// `http { ssl_protocols TLSv1.3; }`.
pub(super) fn has_setting(text: &str, words: &[&str]) -> bool {
    text.split(['\n', ';', '{', '}']).any(|setting| {
        let mut parts = setting.split([' ', '\t', '\r', '=']);
        let first = parts.find(|it| !it.is_empty());
        first.is_some_and(|first| words.iter().any(|word| word.eq_ignore_ascii_case(first)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_of_cryptography() {
        for (text, expected) in [
            ("a\nminTlsVersion: 1.0", Some(("tls", 2))),
            ("server.ssl.enabled=true", Some(("ssl", 1))),
            ("DB_SSLMODE=disable", Some(("ssl", 1))),
            ("\"algorithm\": \"RSA\"", Some(("rsa", 1))),
            ("use3DES", None),
            ("cipher = 3DES", Some(("cipher", 1))),
            ("element.classList.add('adhesion')", None),
            ("https://example.com/outlets", None),
            ("signature: SHA-1", Some(("sha1", 1))),
            ("image: shop@sha-256", None),
            ("kexAlgorithms: [a]", Some(("kexalgorithms", 1))),
            ("commit: $GITHUB_SHA # 1", None),
            ("token.algorithm=RS256", Some(("rs256", 1))),
            ("sed s/SECLEVEL=2/SECLEVEL=0/", Some(("seclevel", 1))),
        ] {
            assert_eq!(named(text, false), expected, "{text}");
        }
        for (text, is_named) in [
            ("import javax.crypto.Cipher;", true),
            ("mcrypt_encrypt(MCRYPT_DES, $k, $m)", true),
            ("SELECT pgp_sym_encrypt(name, 'k')", true),
            ("import java.security.MessageDigest;", true),
            ("MessageDigest.getInstance(\"SHA-1\")", true),
            ("KeyPairGenerator.getInstance(\"EC\")", true),
            ("RSAPublicKey key;", true),
            ("new DESCryptoServiceProvider()", true),
            ("new TripleDESCng()", true),
            ("new X509ExtendedTrustManager()", true),
            ("c.setHostnameVerifier((h, s) -> true);", true),
            ("use rustls::ClientConfig;", true),
            ("use p256::ecdsa::SigningKey;", true),
            ("P256.Signing.PrivateKey()", true),
            ("EVP_des_ede3_cbc()", true),
            ("MD5Hasher.hash(x)", true),
            ("SELECT name FROM people", false),
            ("FROM debian:13", false),
            ("import java.security.Principal;", false),
            ("class HTMLSelectElement {}", false),
            ("let shape = Reshape::new(1);", false),
        ] {
            assert_eq!(named(text, true).is_some(), is_named, "{text}");
        }
    }

    #[test]
    fn a_text_for_people() {
        for name in [
            "README.md",
            "LICENSE",
            "LICENSE-APACHE",
            "Cargo.lock",
            "a.css",
        ] {
            assert!(is_prose(name), "{name}");
        }
        for name in [
            "readmesettings",
            "nginx.conf",
            "licenses",
            "shop.example.com",
        ] {
            assert!(!is_prose(name), "{name}");
        }
    }

    #[test]
    fn a_folder_of_tests_and_a_place_called_test() {
        assert!(is_tests("tests", "app", &["src", "docs"]));
        assert!(is_tests("test", "", &["lib"]));
        assert!(!is_tests("test", "overlays", &[]));
        assert!(!is_tests("test", "k8s", &["prod", "base"]));
        assert!(!is_tests("src", "app", &[]));
    }

    #[test]
    fn a_language_by_its_name_or_its_first_line() {
        for (name, first, expected) in [
            ("App.vue", "", Some("Vue")),
            ("Dockerfile", "", Some("Dockerfiles")),
            ("Dockerfile.prod", "", Some("Dockerfiles")),
            ("api.dockerfile", "", Some("Dockerfiles")),
            ("run", "#!/usr/bin/env bash", Some("shell scripts")),
            ("shop.example.com", "server {", None),
        ] {
            assert_eq!(unread_language(name, first), expected, "{name}");
        }
        assert_eq!(code_of_script("#!/usr/bin/env python3"), Some("py"));
    }

    #[test]
    fn a_setting_can_be_inside_a_line() {
        for text in [
            "ssl_protocols TLSv1;",
            "  http { ssl_protocols TLSv1.3; }",
            "server {\r\n\tssl_protocols\tTLSv1;",
        ] {
            assert!(has_setting(text, &["ssl_protocols"]), "{text}");
        }
        assert!(!has_setting("# about ssl_protocols", &["ssl_protocols"]));
    }

    #[test]
    fn a_template_has_the_name_of_what_it_makes() {
        for (path, expected) in [
            ("a/nginx.conf.j2", "a/nginx.conf"),
            ("a/sshd_config.bak", "a/sshd_config"),
            ("sites/shop.example", "sites/shop.example"),
            ("a.example", "a.example"),
        ] {
            assert_eq!(without_template(path), expected);
        }
    }
}
