//! The files of a project: settings first, then code.

mod apache;
mod caddy;
mod certificates;
mod ciphers;
mod envoy;
mod haproxy;
mod java;
mod kubernetes;
mod nginx;
mod openssl;
mod ssh;
mod terraform;
mod traefik;
mod yaml;

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::clean;
use crate::errors::{CiphoundError, Result};
use crate::model::{Found, NotRead, Origin, Place, Role, Seen, Service, Standing, Subject, Use};
use crate::report::words;

const LARGEST: u64 = 1024 * 1024;
const MOST_ENTRIES: usize = 20_000;
const DEEPEST: usize = 24;
/// More than this from one file says nothing new.
const MOST_USES: usize = 500;
const SKIPPED: [&str; 12] = [
    ".git",
    "node_modules",
    "vendor",
    "third_party",
    "target",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".terraform",
    ".tox",
];

/// The folders of tests. Their weak settings and old certificates are there on purpose.
const TESTS: [&str; 5] = ["tests", "test", "__tests__", "spec", "testdata"];
/// The languages that ciphound cannot read, by the end of the name.
const UNREAD: [(&str, &[&str]); 9] = [
    ("Java", &["java"]),
    ("Kotlin", &["kt"]),
    ("Scala", &["scala"]),
    ("C#", &["cs"]),
    ("Ruby", &["rb"]),
    ("PHP", &["php"]),
    ("C or C++", &["c", "cc", "cpp"]),
    ("Rust", &["rs"]),
    ("Swift", &["swift"]),
];

/// The language of a file of code that ciphound does not read.
fn unread_language(path: &Path) -> Option<&'static str> {
    let ending = path.extension()?.to_str()?.to_ascii_lowercase();
    let mut languages = UNREAD.iter();
    let language = languages.find(|(_, endings)| endings.contains(&ending.as_str()));
    language.map(|(name, _)| *name)
}

/// "test_login.py", "login_test.go", "login.test.ts", "login.spec.js".
fn is_test(path: &Path) -> bool {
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

/// What one file of settings tells, while it is read.
struct Reading<'a> {
    name: &'a str,
    uses: Vec<Use>,
    not_read: Vec<NotRead>,
}

impl<'a> Reading<'a> {
    fn new(name: &'a str) -> Self {
        Self {
            name,
            uses: Vec::new(),
            not_read: Vec::new(),
        }
    }

    fn add(&mut self, line: usize, written: &str, algorithm: &str, role: Role, standing: Standing) {
        let place = Place::file(self.name, line);
        let algorithm = clean::text(algorithm, 60);
        let is_there = self
            .uses
            .iter()
            .any(|old| old.place == place && old.role == role && old.algorithm == algorithm);
        if !is_there && self.uses.len() < MOST_USES {
            self.uses.push(Use {
                algorithm,
                written: clean::text(written, 120),
                role,
                place,
                standing,
                certificate: None,
            });
        }
    }

    /// A version, a cipher: nothing comes first.
    fn write(&mut self, line: usize, written: &str, algorithm: &str, role: Role) {
        self.add(line, written, algorithm, role, Standing::Written);
    }

    fn doubt(&mut self, line: usize, reason: &str) {
        if self.not_read.len() < 50 {
            self.not_read.push(NotRead {
                place: Place::file(self.name, line),
                what: Subject::File,
                reason: clean::text(reason, 160),
                next: "Look at this line yourself.".to_owned(),
            });
        }
    }

    /// The versions from a lowest one to a highest one.
    fn versions(&mut self, line: usize, written: &str, lowest: &str, highest: &str) {
        match (version(lowest), version(highest)) {
            (Some(low), Some(high)) => {
                for found in VERSIONS.iter().take(high + 1).skip(low) {
                    self.write(line, written, found, Role::Protocol);
                }
            }
            _ => self.doubt(line, "the version of TLS on this line is not known"),
        }
    }

    /// A list of key exchanges, the first one first. What comes first for a visitor who can do
    /// everything is the chosen one. `is_partial`: the list also holds defaults that are not written.
    fn exchanges(&mut self, line: usize, written: &str, names: &[String], is_partial: bool) {
        let is_post_quantum = |name: &String| name.contains("MLKEM") || name.contains("ML-KEM");
        let first = names
            .iter()
            .position(is_post_quantum)
            .or(if names.is_empty() { None } else { Some(0) });
        for (at, name) in names.iter().enumerate() {
            let standing = match first == Some(at) && !is_partial {
                true => Standing::Chosen,
                false => Standing::Written,
            };
            self.add(line, written, name, Role::KeyExchange, standing);
        }
    }

    /// A list of groups or curves, as OpenSSL, Go and the others write them.
    fn groups(&mut self, line: usize, written: &str, value: &str) {
        if is_template(value) {
            return self.doubt(line, "a variable stands for the list of groups");
        }
        let mut names = Vec::new();
        let mut is_partial = false;
        for word in value.split([':', '/', ',', ' ']) {
            let word = word.trim_matches(['"', '\'', '[', ']', '*', '?', ';']);
            if word.is_empty() || word.starts_with('-') || word.eq_ignore_ascii_case("auto") {
                continue;
            }
            if word.eq_ignore_ascii_case("default") {
                is_partial = true;
                self.doubt(line, "DEFAULT depends on the version of OpenSSL");
                continue;
            }
            names.push(group(word));
        }
        self.exchanges(line, written, &names, is_partial);
    }

    fn seen(self, program: &str, service: Service) -> Option<Seen> {
        if self.uses.is_empty() && self.not_read.is_empty() {
            return None;
        }
        Some(Seen {
            origin: Origin::File,
            program: Some(program.to_owned()),
            holder: None,
            service,
            place: Place::file(self.name, 0),
            greeting: None,
            cuts_browsers: Vec::new(),
            prefers_old: Vec::new(),
            uses: self.uses,
            not_read: self.not_read,
        })
    }
}

const VERSIONS: [&str; 5] = ["SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"];

/// "TLSv1.2", "tls1.2", "VersionTLS12", "TLSv1_2", "TLS1_2", "1.2": the place in `VERSIONS`.
fn version(word: &str) -> Option<usize> {
    let word = word
        .trim_matches(['"', '\'', ';', ','])
        .to_ascii_lowercase()
        .replace(['_', '.'], "");
    if word == "sslv3" {
        return Some(0);
    }
    let number = ["versiontls", "tlsv", "tls", ""]
        .iter()
        .find_map(|start| word.strip_prefix(start))?;
    match number {
        "1" | "10" => Some(1),
        "11" => Some(2),
        "12" => Some(3),
        "13" => Some(4),
        _ => None,
    }
}

/// The name in our rules. An unknown one stays as written.
fn group(word: &str) -> String {
    use crate::look::names;
    let lower = word.to_ascii_lowercase();
    let lower = lower.as_str();
    match lower {
        "prime256v1" | "p-256" | "curvep256" => return "P-256".to_owned(),
        "p-384" | "curvep384" => return "P-384".to_owned(),
        "p-521" | "curvep521" => return "P-521".to_owned(),
        _ => {}
    }
    let numbers = names::POST_QUANTUM_GROUPS
        .iter()
        .chain(&names::OLDER_GROUPS)
        .chain(&[0x0016, 0x001A, 0x001B, 0x001C]);
    numbers
        .filter_map(|number| names::group(*number))
        .find(|(ours, iana)| ours.eq_ignore_ascii_case(lower) || iana.eq_ignore_ascii_case(lower))
        .map_or_else(|| word.to_owned(), |(ours, _)| ours.to_owned())
}

/// A value that something else fills in.
fn is_template(value: &str) -> bool {
    value.contains('$') || value.contains("{{") || value.contains("<%")
}

/// The line without its comment.
fn code_of(line: &str) -> &str {
    let line = line.trim();
    if line.starts_with('#') {
        return "";
    }
    line.split(" #").next().unwrap_or("").trim_end()
}

/// The reader of a file, by its path and its text, and the word for the note.
fn settings(path: &str, name: &str, text: &str) -> (Option<Seen>, &'static str) {
    let lower = path.to_ascii_lowercase();
    let file = lower.rsplit('/').next().unwrap_or("");
    let ending = file.rsplit_once('.').map_or("", |(_, ending)| ending);
    let is_yaml = matches!(ending, "yaml" | "yml");
    if ending == "pub" {
        return (certificates::public_key(name, text), "public key");
    }
    if ending == "tf" {
        return (terraform::read(name, text), "of Terraform");
    }
    if file == "java.security" {
        return (java::read(name, text), "of Java");
    }
    if file.ends_with("openssl.cnf")
        || ending == "cnf"
            && (text.contains("[system_default_sect]") || text.contains("openssl_conf"))
    {
        return (openssl::read(name, text), "of OpenSSL");
    }
    if ssh::is_config(&lower) {
        return (ssh::read(name, text), "of SSH");
    }
    if file == "caddyfile" || ending == "caddy" {
        return (caddy::read(name, text), "of Caddy");
    }
    if is_yaml || ending == "toml" {
        if is_yaml && kubernetes::is_it(text) {
            return (kubernetes::read(name, text), "of Kubernetes");
        }
        if is_yaml
            && [
                "tls_minimum_protocol_version",
                "cipher_suites",
                "ecdh_curves",
            ]
            .iter()
            .any(|key| text.contains(key))
        {
            return (envoy::read(name, text), "of Envoy");
        }
        if ["minVersion", "cipherSuites", "curvePreferences"]
            .iter()
            .any(|key| text.contains(key))
        {
            return (traefik::read(name, text), "of Traefik");
        }
    }
    if matches!(ending, "" | "conf" | "cfg" | "htaccess") {
        if lower.contains("haproxy") {
            return (haproxy::read(name, text), "of HAProxy");
        }
        let has_apache =
            ending == "conf" && (text.contains("SSLEngine") || text.contains("SSLProtocol"));
        if lower.contains("apache") || lower.contains("httpd") || has_apache {
            return (apache::read(name, text), "of Apache");
        }
        if lower.contains("nginx")
            || ending == "conf" && (text.contains("ssl_") || text.contains("server {"))
        {
            return (nginx::read(name, text), "of nginx");
        }
    }
    if matches!(ending, "pem" | "crt" | "cer" | "cert")
        || text.contains("-----BEGIN CERTIFICATE-----")
    {
        return (certificates::read(name, text), "certificate");
    }
    (None, "")
}

#[derive(Default)]
struct Walk {
    entries: usize,
    files: usize,
    large: usize,
    unreadable: usize,
    /// How many files of each kind, in the order they were met.
    kinds: Vec<(&'static str, usize)>,
    /// How many files of each language that ciphound does not read.
    unread: Vec<(&'static str, usize)>,
    /// How many files of tests: they are counted, and not opened.
    tests: usize,
    is_in_tests: bool,
    seen: Vec<Seen>,
    stopped: Option<&'static str>,
}

fn count(kinds: &mut Vec<(&'static str, usize)>, kind: &'static str) {
    match kinds.iter_mut().find(|(known, _)| *known == kind) {
        Some((_, count)) => *count += 1,
        None => kinds.push((kind, 1)),
    }
}

impl Walk {
    fn folder(&mut self, folder: &Path, shown: &str, depth: usize) {
        let Ok(found) = std::fs::read_dir(folder) else {
            self.unreadable += 1;
            return;
        };
        let mut entries: Vec<(String, PathBuf, std::fs::FileType)> = Vec::new();
        for entry in found.flatten() {
            if self.entries >= MOST_ENTRIES {
                self.stopped = Some("there are more than 20,000 files and folders");
                break;
            }
            self.entries += 1;
            // This does not follow a link.
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            entries.push((name, entry.path(), kind));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path, kind) in entries {
            let shown = match shown {
                "" => name.clone(),
                shown => format!("{shown}/{name}"),
            };
            if kind.is_dir() {
                if SKIPPED.contains(&name.as_str()) {
                    continue;
                }
                if depth >= DEEPEST {
                    self.stopped = Some("some folders are more than 24 deep");
                    continue;
                }
                // Only below the folder that was asked for: "ciphound ./tests" reads it.
                let was_in_tests = self.is_in_tests;
                self.is_in_tests |= TESTS.contains(&name.as_str());
                self.folder(&path, &shown, depth + 1);
                self.is_in_tests = was_in_tests;
            } else if kind.is_file() && (self.is_in_tests || is_test(&path)) {
                self.tests += 1;
            } else if kind.is_file() {
                self.file(&path, &shown);
            }
        }
    }

    fn file(&mut self, path: &Path, shown: &str) {
        let mut bytes = Vec::new();
        let read = std::fs::File::open(path)
            .and_then(|file| file.take(LARGEST + 1).read_to_end(&mut bytes));
        if read.is_err() {
            self.unreadable += 1;
            return;
        }
        if bytes.len() as u64 > LARGEST {
            self.large += 1;
            return;
        }
        self.files += 1;
        let text = String::from_utf8_lossy(&bytes);
        let shown = clean::text(shown, 300);
        let full = path.to_string_lossy().replace('\\', "/");
        let (seen, kind) = if crate::look::code::is_code(path) {
            (crate::look::code::read(&shown, &text), "of code")
        } else {
            settings(&full, &shown, &text)
        };
        // A file that ciphound knows how to read counts, also when it shows nothing.
        if !kind.is_empty() {
            count(&mut self.kinds, kind);
        } else if let Some(language) = unread_language(path) {
            count(&mut self.unread, language);
        }
        self.seen.extend(seen);
    }

    fn notes(&self) -> Vec<(String, String)> {
        // The kinds with the most files first: the list is cut after a few.
        let mut sorted = self.kinds.clone();
        sorted.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        let kinds: Vec<String> = sorted
            .iter()
            .map(|(kind, count)| match kind.starts_with("of ") {
                true => format!("{count} {kind}"),
                false => words::plural(*count, kind),
            })
            .collect();
        // The others are not of a kind that ciphound reads: a text, a picture.
        let known: usize = self.kinds.iter().map(|(_, count)| count).sum();
        let mut read = match known == self.files {
            true => words::plural(self.files, "file"),
            false => format!("{known} of {}", words::plural(self.files, "file")),
        };
        if let Some(others) = sorted.get(3..).filter(|others| others.len() > 1) {
            let count: usize = others.iter().map(|(_, count)| count).sum();
            let first: Vec<&str> = kinds.iter().take(3).map(String::as_str).collect();
            read = format!("{read}: {} and {count} of other kinds", first.join(", "));
        } else if !kinds.is_empty() {
            read = format!("{read}: {}", words::listed(&kinds));
        }
        let mut notes = vec![("Read".to_owned(), read)];
        let mut skipped = Vec::new();
        if self.large > 0 {
            let files = words::plural(self.large, "file");
            skipped.push(format!("{files} larger than 1 MB"));
        }
        if self.unreadable > 0 {
            skipped.push(format!("{} that could not be opened", self.unreadable));
        }
        if !skipped.is_empty() {
            notes.push(("Not read".to_owned(), words::listed(&skipped)));
        }
        if self.tests > 0 {
            let files = words::plural(self.tests, "file");
            notes.push(("Skipped".to_owned(), format!("{files} of tests")));
        }
        notes
    }
}

/// Read a folder, or one file.
pub fn look(path: &Path) -> Result<Found> {
    let title = clean::text(&path.to_string_lossy(), 300);
    let mut walk = Walk::default();
    if path.is_dir() {
        walk.folder(path, "", 0);
    } else {
        walk.file(path, &title);
    }
    if walk.files == 0 && walk.unreadable > 0 {
        let message = format!("{title} cannot be read");
        return Err(CiphoundError::new(
            "unreadable",
            message,
            "Check its rights.",
        ));
    }
    // One file that says nothing to ciphound is not a file with nothing to change.
    if !path.is_dir() && walk.kinds.is_empty() && walk.large == 0 {
        let message = format!("{title} is not a kind of file that ciphound reads");
        let next = "It reads the settings of servers, certificates, code and CBOMs.";
        return Err(CiphoundError::new("unknown_file", message, next));
    }
    let mut left_out = Vec::new();
    if let Some(reason) = walk.stopped {
        left_out.push(reason.to_owned());
    }
    if walk.large > 0 {
        left_out.push(format!(
            "{} larger than 1 MB",
            words::plural(walk.large, "file")
        ));
    }
    if walk.unreadable > 0 {
        let files = words::plural(walk.unreadable, "file or folder");
        left_out.push(format!("{files} could not be opened"));
    }
    let notes = walk.notes();
    let mut seen = walk.seen;
    let mut not_read = Vec::new();
    let mut doubt = |reason: String, next: &str| {
        not_read.push(NotRead {
            place: Place::file(&title, 0),
            what: Subject::File,
            reason,
            next: next.to_owned(),
        });
    };
    if !walk.unread.is_empty() {
        let files = |(name, count): &(&str, usize)| words::plural(*count, &format!("{name} file"));
        let files: Vec<String> = walk.unread.iter().map(files).collect();
        let these = match walk.unread.len() {
            1 => "this language",
            _ => "these languages",
        };
        doubt(
            format!("{}: ciphound does not read {these}", words::listed(&files)),
            "Look at the cryptography of these files yourself.",
        );
    }
    if !left_out.is_empty() {
        doubt(
            words::listed(&left_out),
            "Check the rights, or give a smaller folder.",
        );
    }
    if !not_read.is_empty() {
        seen.push(Seen {
            origin: Origin::File,
            program: None,
            holder: None,
            service: Service::Other,
            place: Place::file(&title, 0),
            greeting: None,
            cuts_browsers: Vec::new(),
            prefers_old: Vec::new(),
            uses: Vec::new(),
            not_read,
        });
    }
    Ok(Found { title, seen, notes })
}
