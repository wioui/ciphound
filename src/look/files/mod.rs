//! The files of a project: settings first, then code.

mod apache;
mod caddy;
mod certificates;
mod ciphers;
mod envoy;
mod haproxy;
mod includes;
mod java;
mod kinds;
mod kubernetes;
mod nginx;
mod openssl;
mod ssh;
mod terraform;
mod traefik;
mod yaml;

use std::io::Read;
use std::path::{Path, PathBuf};

use rustls::pki_types::TrustAnchor;

use self::certificates::Held;
use self::includes::Target;
use crate::clean;
use crate::errors::{CiphoundError, Result};
use crate::model::{
    Certificate, Found, NotRead, Origin, Place, Role, Seen, Service, Standing, Subject, Tests, Use,
};
use crate::report::words;
use crate::rules::matches;

const LARGEST: u64 = 1024 * 1024;
/// Until this size, ciphound looks for the words of cryptography in a file, without reading more.
const LARGEST_TO_SCAN: u64 = 16 * 1024 * 1024;
const MOST_ENTRIES: usize = 20_000;
const DEEPEST: usize = 24;
/// More than this from one file says nothing new.
const MOST_USES: usize = 500;
/// A project can have more files to look at than anybody reads.
const MOST_DOUBTS: usize = 200;
/// The files that somebody does not want in the answer: one name for each line, with "*".
pub(super) const IGNORE: &str = ".ciphoundignore";

/// What one file of settings tells, while it is read.
struct Reading<'a> {
    name: &'a str,
    uses: Vec<Use>,
    not_read: Vec<NotRead>,
    /// The servers that the lines are for, in the settings of a client.
    visits: String,
}

impl<'a> Reading<'a> {
    fn new(name: &'a str) -> Self {
        Self {
            name,
            uses: Vec::new(),
            not_read: Vec::new(),
            visits: String::new(),
        }
    }

    fn add(&mut self, line: usize, written: &str, algorithm: &str, role: Role, standing: Standing) {
        let place = Place {
            visits: self.visits.clone(),
            ..Place::file(self.name, line)
        };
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

    /// A key or a signature of a certificate, that can be in another file than the first one.
    fn add_of(
        &mut self,
        place: &Place,
        (written, algorithm): (&str, &str),
        role: Role,
        certificate: &Certificate,
    ) {
        self.uses.push(Use {
            algorithm: clean::text(algorithm, 60),
            written: clean::text(written, 120),
            role,
            place: place.clone(),
            standing: Standing::Written,
            certificate: Some(certificate.clone()),
        });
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

/// The words that start a line of these programs, and of no other.
const NGINX: [&str; 6] = [
    "ssl_protocols",
    "ssl_ciphers",
    "ssl_certificate",
    "ssl_ecdh_curve",
    "ssl_conf_command",
    "ssl_dhparam",
];
const APACHE: [&str; 5] = [
    "SSLEngine",
    "SSLProtocol",
    "SSLCipherSuite",
    "SSLOpenSSLConfCmd",
    "SSLCertificateFile",
];
const HAPROXY: [&str; 3] = [
    "ssl-default-bind-options",
    "ssl-default-bind-ciphers",
    "ssl-default-bind-curves",
];
const OPENSSL: [&str; 3] = ["MinProtocol", "CipherString", "openssl_conf"];
const OPENSSH: [&str; 4] = [
    "KexAlgorithms",
    "HostKeyAlgorithms",
    "PubkeyAcceptedAlgorithms",
    "PubkeyAcceptedKeyTypes",
];

type Settings = (Vec<Seen>, &'static str);

/// The reader of a file, by its path and its text, and the word for the note. No word: ciphound does
/// not read this kind of file.
fn settings(path: &str, name: &str, text: &str, language: Option<&str>) -> Settings {
    let one = |seen: Option<Seen>, kind| (seen.into_iter().collect(), kind);
    let lower = path.to_ascii_lowercase();
    let lower = kinds::without_template(&lower);
    let file = lower.rsplit('/').next().unwrap_or("");
    let ending = file.rsplit_once('.').map_or("", |(_, ending)| ending);
    let is_yaml = matches!(ending, "yaml" | "yml");
    let has = |words: &[&str]| kinds::has_setting(text, words);
    let is_key_list = ending == "pub" || file.starts_with("authorized_keys");
    if (is_key_list || file.contains("known_hosts") || ending.is_empty())
        && certificates::has_ssh_key(text)
    {
        return one(certificates::ssh_keys(name, text), "public key");
    }
    if ending == "tf" {
        return one(terraform::read(name, text), "of Terraform");
    }
    if file == "java.security" {
        return one(java::read(name, text), "of Java");
    }
    if ssh::is_config(lower) {
        return one(ssh::read(name, text), "of SSH");
    }
    if file == "caddyfile" || ending == "caddy" {
        return one(caddy::read(name, text), "of Caddy");
    }
    if is_yaml || ending == "toml" {
        // The settings of nginx can be a text inside: they are read as those of a file.
        let inside = is_yaml && has(&NGINX);
        let inside = inside.then(|| nginx::read(name, text)).flatten();
        let (seen, kind) = of_containers(name, text, is_yaml);
        let kind = match (&inside, kind) {
            (Some(_), "") => "of nginx",
            (_, kind) => kind,
        };
        return (inside.into_iter().chain(seen).collect(), kind);
    }
    if file.ends_with("openssl.cnf") || ending == "cnf" && has(&OPENSSL) {
        return one(openssl::read(name, text), "of OpenSSL");
    }
    if matches!(ending, "conf" | "cfg" | "htaccess" | "inc") {
        if lower.contains("haproxy") {
            return one(haproxy::read(name, text), "of HAProxy");
        }
        if lower.contains("apache") || lower.contains("httpd") {
            return one(apache::read(name, text), "of Apache");
        }
    }
    // The name of a site is often the name of its file, "sites-available/shop.example.com": what is
    // written there says more than the end of the name. Code, texts and data only quote settings.
    let is_quoted = kinds::is_prose(file) && ending != "txt" || kinds::is_data(ending);
    if is_quoted || language.is_some() || text.contains('\0') {
        return (Vec::new(), "");
    }
    if has(&NGINX)
        || lower.contains("nginx") && has(&["server", "listen", "location", "include"])
        || ending == "conf" && text.contains("server {")
    {
        return one(nginx::read(name, text), "of nginx");
    }
    if has(&APACHE) || has(&["<VirtualHost"]) {
        return one(apache::read(name, text), "of Apache");
    }
    if has(&HAPROXY) {
        return one(haproxy::read(name, text), "of HAProxy");
    }
    if has(&OPENSSH) {
        return one(ssh::read(name, text), "of SSH");
    }
    if has(&OPENSSL) {
        return one(openssl::read(name, text), "of OpenSSL");
    }
    (Vec::new(), "")
}

/// Kubernetes, Envoy and Traefik.
fn of_containers(name: &str, text: &str, is_yaml: bool) -> (Option<Seen>, &'static str) {
    let has = |words: &[&str]| words.iter().any(|word| text.contains(word));
    if is_yaml && kubernetes::is_it(text) {
        return (kubernetes::read(name, text), "of Kubernetes");
    }
    if is_yaml
        && has(&[
            "tls_minimum_protocol_version",
            "cipher_suites",
            "ecdh_curves",
        ])
    {
        return (envoy::read(name, text), "of Envoy");
    }
    if has(&["minVersion", "cipherSuites", "curvePreferences"]) {
        return (traefik::read(name, text), "of Traefik");
    }
    (None, "")
}

pub(super) fn base64(text: &str) -> Option<Vec<u8>> {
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

// --- the walk ------------------------------------------------------------------------------------

/// Whose files are in a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Area {
    Own,
    /// Below "vendor" or "dist": the settings count, and the code is not read.
    Others,
    Tests,
}

/// Files that ciphound does not read for the same reason: one doubt for all.
struct Group {
    reason: &'static str,
    /// "Java", in "ciphound does not read Java".
    what: String,
    next: &'static str,
    count: usize,
    first: String,
}

const NOT_READ: &str = "ciphound does not read";
const PRIVATE: &str = "it is a private key, and ciphound never opens one";
const LOOK: &str = "Look at the cryptography of these files yourself.";
const OPEN: &str = "Check the rights, or give a smaller folder.";

struct Walk {
    /// The folder that was asked for, or the one of the file.
    root: PathBuf,
    is_folder: bool,
    entries: usize,
    files: usize,
    /// How many files of each kind, in the order they were met.
    kinds: Vec<(&'static str, usize)>,
    /// Files of another kind, where nothing names cryptography.
    quiet: usize,
    /// Folders that a tool made: never opened.
    made: Vec<String>,
    /// The names of `.ciphoundignore`, and how many files and folders they left out.
    patterns: Vec<String>,
    ignored: usize,
    /// What git leaves out, among the folders of `kinds::OF_OTHERS`.
    git: Vec<String>,
    groups: Vec<Group>,
    /// The names of the private keys that the settings of a server name, with their certificate.
    keys: Vec<String>,
    not_read: Vec<NotRead>,
    held: Vec<Held>,
    seen: Vec<Seen>,
    tests: Tests,
    held_in_tests: Vec<Held>,
}

fn count(kinds: &mut Vec<(&'static str, usize)>, kind: &'static str) {
    match kinds.iter_mut().find(|(known, _)| *known == kind) {
        Some((_, count)) => *count += 1,
        None => kinds.push((kind, 1)),
    }
}

/// The lines of a small list of names, such as `.gitignore`.
fn lines_of(file: &Path) -> Vec<String> {
    let mut text = String::new();
    if let Ok(file) = std::fs::File::open(file) {
        let _ = file.take(64 * 1024).read_to_string(&mut text);
    }
    let lines = text.lines().map(str::trim);
    let lines = lines.filter(|line| !line.is_empty() && !line.starts_with('#'));
    lines.map(str::to_owned).collect()
}

/// The names of the folders that a `.gitignore` leaves out whole: "/dist/" and "**/build".
fn git_ignores(folder: &Path) -> Vec<String> {
    let lines = lines_of(&folder.join(".gitignore")).into_iter();
    let name = |line: String| {
        let line = line.trim_start_matches("**/").trim_start_matches('/');
        let line = line.trim_end_matches("/**").trim_end_matches("/*");
        line.trim_end_matches('/').to_owned()
    };
    lines.map(name).collect()
}

impl Walk {
    fn new(path: &Path) -> Self {
        let is_folder = path.is_dir();
        let whole = path.canonicalize().unwrap_or_else(|_| path.to_owned());
        let root = match is_folder {
            true => whole,
            false => whole.parent().unwrap_or(Path::new("/")).to_owned(),
        };
        // The list of git at the top of the project is for its folders too.
        let above = root.ancestors().skip(1);
        let mut git = Vec::new();
        if is_folder && !root.join(".git").exists() {
            for folder in above.take(DEEPEST) {
                git.extend(git_ignores(folder));
                if folder.join(".git").exists() {
                    break;
                }
            }
        }
        Self {
            patterns: match is_folder {
                true => lines_of(&root.join(IGNORE)),
                false => Vec::new(),
            },
            root,
            is_folder,
            git,
            entries: 0,
            files: 0,
            kinds: Vec::new(),
            quiet: 0,
            made: Vec::new(),
            ignored: 0,
            groups: Vec::new(),
            keys: Vec::new(),
            not_read: Vec::new(),
            held: Vec::new(),
            seen: Vec::new(),
            tests: Tests::default(),
            held_in_tests: Vec::new(),
        }
    }

    /// One more file that is not read, with the others of the same reason.
    fn group(&mut self, reason: &'static str, what: &str, next: &'static str, file: &str) {
        let same = |group: &&mut Group| group.reason == reason && group.what == what;
        match self.groups.iter_mut().find(same) {
            Some(group) => group.count += 1,
            None => self.groups.push(Group {
                reason,
                what: what.to_owned(),
                next,
                count: 1,
                first: file.to_owned(),
            }),
        }
    }

    fn doubt(&mut self, file: &str, line: usize, reason: &str, next: &str) {
        if self.not_read.len() >= MOST_DOUBTS {
            return self.group("ciphound says no more than 200 files alone", "", LOOK, file);
        }
        self.not_read.push(NotRead {
            place: Place::file(file, line),
            what: Subject::File,
            reason: clean::text(reason, 200),
            next: next.to_owned(),
        });
    }

    /// Named in `.ciphoundignore`? "*.pem" is for every folder, and "old/keys" for this one only.
    fn is_ignored(&self, name: &str, shown: &str) -> bool {
        self.patterns.iter().any(|pattern| {
            let is_path = pattern.trim_end_matches('/').contains('/');
            let pattern = pattern.trim_start_matches('/').trim_end_matches('/');
            matches(pattern, if is_path { shown } else { name })
        })
    }

    fn folder(&mut self, folder: &Path, shown: &str, depth: usize, area: Area) {
        let Ok(found) = std::fs::read_dir(folder) else {
            return self.group("it could not be opened", "", OPEN, shown);
        };
        let mut entries: Vec<(String, PathBuf, std::fs::FileType)> = Vec::new();
        for entry in found.flatten() {
            if self.entries >= MOST_ENTRIES {
                let reason = "ciphound stops after 20,000 files and folders";
                return self.group(reason, "", "Give a smaller folder.", shown);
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
        let folders = entries.iter().filter(|(_, _, kind)| kind.is_dir());
        let folders: Vec<String> = folders.map(|(name, _, _)| name.clone()).collect();
        let before = self.git.len();
        self.git.extend(git_ignores(folder));
        for (name, path, kind) in &entries {
            let shown = match shown {
                "" => name.clone(),
                shown => format!("{shown}/{name}"),
            };
            if self.is_ignored(name, &shown) {
                self.ignored += 1;
            } else if kind.is_symlink() {
                self.link(path, &shown, area);
            } else if kind.is_dir() {
                let parent = folder.file_name().unwrap_or_default().to_string_lossy();
                let area = match area {
                    // Only below the folder that was asked for: "ciphound ./tests" reads it.
                    Area::Own | Area::Others
                        if kinds::is_tests(name, &parent, &short(&folders)) =>
                    {
                        Area::Tests
                    }
                    Area::Own if kinds::OF_OTHERS.contains(&name.as_str()) => Area::Others,
                    area => area,
                };
                let is_made = kinds::MADE.contains(&name.as_str())
                    || area == Area::Others
                        && kinds::OF_OTHERS.contains(&name.as_str())
                        && (self.git.contains(name) || path.join("CACHEDIR.TAG").exists());
                if is_made {
                    if name != ".git" && !self.made.contains(name) {
                        self.made.push(name.clone());
                    }
                } else if depth >= DEEPEST {
                    self.group("a folder is more than 24 deep", "", OPEN, &shown);
                } else {
                    self.folder(path, &shown, depth + 1, area);
                }
            } else if kind.is_file() {
                let area = match kinds::is_test(path) {
                    true => Area::Tests,
                    false => area,
                };
                self.file(path, &shown, area);
            }
        }
        self.git.truncate(before);
    }

    /// A link is not followed: it can lead to any file of this machine. What it leads to is read
    /// where it is, when that is in the same folder.
    fn link(&mut self, path: &Path, shown: &str, area: Area) {
        if area == Area::Tests {
            return;
        }
        let is_here = path
            .canonicalize()
            .is_ok_and(|target| target.starts_with(&self.root));
        if !is_here {
            let shown = clean::text(shown, 300);
            let reason = "it is a link that leaves the folder, and ciphound does not follow it";
            self.doubt(&shown, 0, reason, "Give the folder that it leads to.");
        }
    }

    fn file(&mut self, path: &Path, shown: &str, area: Area) {
        let shown = clean::text(shown, 300);
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let is_test = area == Area::Tests;
        match is_test {
            true => self.tests.files += 1,
            false => self.files += 1,
        }
        if kinds::is_media(&name) {
            self.quiet += usize::from(!is_test);
            return;
        }
        let mut bytes = Vec::new();
        let read = std::fs::File::open(path)
            .and_then(|file| file.take(LARGEST_TO_SCAN + 1).read_to_end(&mut bytes));
        let is_large = bytes.len() as u64 > LARGEST;
        if is_large && !is_test && !names_something(&name, &bytes) {
            self.quiet += 1;
            return;
        }
        if read.is_err() || is_large {
            let (reason, next) = match is_large {
                true => ("it is larger than 1 MB", LOOK),
                false => ("it could not be opened", OPEN),
            };
            if !is_test {
                self.group(reason, "", next, &shown);
            }
            return;
        }
        if let Some(held) = certificates::binary(&shown, &bytes) {
            return self.hold(vec![held], is_test);
        }
        let text = String::from_utf8_lossy(&bytes);
        let first = text.lines().next().unwrap_or_default();
        let script = match name.contains('.') {
            true => None,
            false => kinds::code_of_script(first),
        };
        if crate::look::code::is_code(path) || script.is_some() {
            if area == Area::Others {
                let reason = "ciphound does not read the code of others, or what a tool built";
                return self.group(reason, "", "Give its folder alone.", &shown);
            }
            let seen = match script {
                Some(ending) => crate::look::code::read_as(&shown, ending, &text),
                None => crate::look::code::read(&shown, &text),
            };
            return self.tell(seen.into_iter().collect(), "of code", is_test);
        }
        let mut is_known = false;
        if certificates::has_certificate(&text) {
            let (held, not_read) = certificates::read(&shown, &text);
            is_known = true;
            self.hold(held, is_test);
            if !is_test {
                self.not_read.extend(not_read);
            }
        }
        if let Some(keys) = certificates::public_keys(&shown, &text) {
            is_known = true;
            self.tell(vec![keys], "public key", is_test);
        }
        let full = path.to_string_lossy().replace('\\', "/");
        let language = kinds::unread_language(&name, first);
        let (seen, kind) = settings(&full, &shown, &text, language);
        if !kind.is_empty() {
            if !is_test {
                self.includes(path, &shown, &text, &seen, kind);
            }
            return self.tell(seen, kind, is_test);
        }
        if !is_known && !is_test {
            self.unknown(path, &shown, &text, language, area);
        }
    }

    /// A file that no reader knows. It counts as read only when nothing in it names cryptography.
    fn unknown(
        &mut self,
        path: &Path,
        shown: &str,
        text: &str,
        language: Option<&str>,
        area: Area,
    ) {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if certificates::has_private_key(text) {
            if !has_public_half(path) {
                self.doubt(
                    shown,
                    0,
                    PRIVATE,
                    "Give its certificate, or its public key.",
                );
            } else {
                self.quiet += 1;
            }
        } else if kinds::is_prose(&name) || text.trim().is_empty() {
            self.quiet += 1;
        } else if let Some(language) = language {
            if kinds::named(text, true).is_none() {
                self.quiet += 1;
                return;
            }
            match area {
                Area::Others => {
                    let reason = "ciphound does not read the code of others, or what a tool built";
                    self.group(reason, "", "Give its folder alone.", shown);
                }
                _ => self.group(NOT_READ, language, LOOK, shown),
            }
        } else if text.contains('\0') {
            self.group(
                NOT_READ,
                "a program, an archive or a store of keys",
                LOOK,
                shown,
            );
        } else if crate::look::bom::is_bom(text) {
            // What ciphound wrote about these files says nothing more than they do.
            if crate::look::bom::is_of_folder(text) {
                self.quiet += 1;
            } else {
                let next = "Give each one alone: ciphound cbom.json";
                self.group("ciphound does not read a CBOM in a folder", "", next, shown);
            }
        } else if let Some((word, line)) = kinds::named(text, false) {
            let reason =
                format!("it names cryptography, and {NOT_READ} this kind of file (\"{word}\")");
            self.doubt(shown, line, &reason, "Look at this file yourself.");
        } else {
            self.quiet += 1;
        }
    }

    /// The files that this one names. Those that ciphound does not read are said.
    fn includes(&mut self, path: &Path, shown: &str, text: &str, seen: &[Seen], kind: &str) {
        let path = path.canonicalize().unwrap_or_else(|_| path.to_owned());
        for port in seen {
            let program = port.program.as_deref().unwrap_or("");
            self.named_by(program, &path, shown, text);
        }
        // A file can hold nothing but the names of others.
        if seen.is_empty() {
            let program = match kind {
                "of SSH" => "OpenSSH",
                kind => kind.trim_start_matches("of "),
            };
            self.named_by(program, &path, shown, text);
        }
        for key in includes::keys(text) {
            let name = key.rsplit('/').next().unwrap_or(key);
            self.keys.push(name.to_owned());
        }
        for (line, value) in includes::certificates(text) {
            let is_here = includes::find(&path, &self.root, value) == Target::Here;
            if is_here && self.is_folder || self.not_read.len() >= MOST_DOUBTS {
                continue;
            }
            let value = clean::text(value, 100);
            self.not_read.push(NotRead {
                place: Place::file(shown, line),
                what: Subject::Named,
                reason: format!("it names the certificate {value}, that ciphound did not read"),
                next: "Ask the site that uses it: ciphound example.com".to_owned(),
            });
        }
    }

    /// The doubt about a private key has an end: the settings name its certificate next to it.
    fn forget_known_keys(&mut self) {
        let keys = std::mem::take(&mut self.keys);
        let is_known = |doubt: &NotRead| {
            let name = doubt.place.host.rsplit('/').next().unwrap_or_default();
            doubt.reason == PRIVATE && keys.iter().any(|key| key == name)
        };
        let before = self.not_read.len();
        self.not_read.retain(|doubt| !is_known(doubt));
        self.quiet += before - self.not_read.len();
    }

    fn named_by(&mut self, program: &str, path: &Path, shown: &str, text: &str) {
        for (line, value) in includes::of(program, text) {
            let target = includes::find(path, &self.root, &value);
            let is_read = target == Target::Here && self.is_folder || target == Target::Nothing;
            if is_read {
                continue;
            }
            let value = clean::text(&value, 100);
            let (reason, next) = match self.is_folder {
                true => ("that is not in this folder", "Look at this file too."),
                false => ("and ciphound only read this file", "Give its folder."),
            };
            self.doubt(shown, line, &format!("it includes {value}, {reason}"), next);
        }
    }

    fn hold(&mut self, held: Vec<Held>, is_test: bool) {
        match is_test {
            true => self.held_in_tests.extend(held),
            false => {
                count(&mut self.kinds, "certificate");
                self.held.extend(held);
            }
        }
    }

    /// A file that ciphound knows how to read counts, also when it shows nothing.
    fn tell(&mut self, seen: Vec<Seen>, kind: &'static str, is_test: bool) {
        if is_test {
            return self.tests.seen.extend(seen);
        }
        count(&mut self.kinds, kind);
        self.seen.extend(seen);
    }

    /// How many files ciphound can answer for.
    fn read(&self) -> usize {
        let known = self.kinds.iter().map(|(_, count)| count);
        known.sum::<usize>() + self.quiet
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
        let known = self.read();
        let mut read = match known == self.files {
            true => words::plural(self.files, "file"),
            false => format!("{known} of {}", words::plural(self.files, "file")),
        };
        let mut kinds = match sorted.get(3..).filter(|others| others.len() > 1) {
            Some(others) => {
                let count: usize = others.iter().map(|(_, count)| count).sum();
                let first = kinds.into_iter().take(3);
                first.chain([format!("{count} of other kinds")]).collect()
            }
            None => kinds,
        };
        // Opened, or a picture: nothing in it names cryptography.
        if self.quiet > 0 {
            kinds.push(format!("{} without cryptography", self.quiet));
        }
        if !kinds.is_empty() {
            read = format!("{read}: {}", words::listed(&kinds));
        }
        let mut notes = vec![("Read".to_owned(), read)];
        let mut skipped = Vec::new();
        if !self.made.is_empty() {
            let made = words::a_few(&self.made, 3);
            skipped.push(format!("{made}, that a tool made"));
        }
        if self.ignored > 0 {
            let what = match self.ignored {
                1 => "1 file or folder".to_owned(),
                count => format!("{count} files and folders"),
            };
            skipped.push(format!("{what} of {IGNORE}"));
        }
        if !skipped.is_empty() {
            notes.push(("Skipped".to_owned(), skipped.join(". ")));
        }
        notes
    }
}

/// Can a file that is too large to be read say something about cryptography?
fn names_something(name: &str, bytes: &[u8]) -> bool {
    if kinds::is_prose(name) {
        return false;
    }
    bytes.len() as u64 > LARGEST_TO_SCAN
        || bytes.contains(&0)
        || kinds::named(&String::from_utf8_lossy(bytes), true).is_some()
}

fn short(names: &[String]) -> Vec<&str> {
    names.iter().map(String::as_str).collect()
}

/// "id_rsa.pub" next to "id_rsa", "shop.crt" next to "shop.key", and the names of certbot: they say
/// all that ciphound wants to know of a private key.
fn has_public_half(path: &Path) -> bool {
    let is_there = |path: PathBuf| path.is_file();
    let mut whole = path.as_os_str().to_owned();
    whole.push(".pub");
    let same = ["pub", "crt", "cer", "pem", "cert"].iter().map(|ending| {
        let other = path.with_extension(ending);
        // "shop.pem" is not next to itself.
        other != path && is_there(other)
    });
    let is_certbot = path
        .file_stem()
        .is_some_and(|stem| stem.to_string_lossy().starts_with("privkey"));
    is_there(whole.into())
        || same.into_iter().any(|is_there| is_there)
        || is_certbot
            && ["cert.pem", "fullchain.pem"]
                .iter()
                .any(|name| is_there(path.with_file_name(name)))
}

/// Read a folder, or one file. `roots` are the authorities of the public web.
pub fn look(path: &Path, roots: &[TrustAnchor<'_>]) -> Result<Found> {
    let title = clean::text(&path.to_string_lossy(), 300);
    let mut walk = Walk::new(path);
    if walk.is_folder {
        walk.folder(path, "", 0, Area::Own);
    } else {
        // The one that was asked for is never a test.
        walk.file(path, &title, Area::Own);
        refuse(&walk, path, &title)?;
    }
    if walk.files == 0 && walk.tests.files == 0 && walk.groups.iter().any(|it| it.next == OPEN) {
        let message = format!("{title} cannot be read");
        return Err(CiphoundError::new(
            "unreadable",
            message,
            "Check its rights.",
        ));
    }
    walk.forget_known_keys();
    let notes = walk.notes();
    let read = walk.read();
    let mut seen = std::mem::take(&mut walk.seen);
    seen.extend(certificates::tell(&walk.held, roots));
    let mut tests = std::mem::take(&mut walk.tests);
    tests
        .seen
        .extend(certificates::tell(&walk.held_in_tests, roots));
    let mut not_read = std::mem::take(&mut walk.not_read);
    not_read.extend(walk.groups.iter().map(|group| {
        let reason = match group.what.as_str() {
            "" => group.reason.to_owned(),
            what => format!("{} {what}", group.reason),
        };
        let files = match group.count {
            1 => format!("1 file: {}", group.first),
            count => format!("{count} files, such as {}", group.first),
        };
        NotRead {
            place: Place::file(&title, 0),
            what: Subject::File,
            reason: format!("{reason} ({files})"),
            next: group.next.to_owned(),
        }
    }));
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
    Ok(Found {
        title,
        seen,
        notes,
        read,
        tests,
    })
}

/// The lines of `~/.ssh/config` that are only for some servers: what `ssh` offers to all of them does
/// not show these.
pub fn of_some_servers(name: &str, text: &str) -> Option<Seen> {
    let mut seen = ssh::read(name, text)?;
    seen.uses.retain(|found| !found.place.visits.is_empty());
    seen.not_read.clear();
    (!seen.uses.is_empty()).then_some(seen)
}

/// One file that says nothing to ciphound is not a file with nothing to change.
fn refuse(walk: &Walk, path: &Path, title: &str) -> Result<()> {
    if !walk.kinds.is_empty() {
        return Ok(());
    }
    let is = |reason: &str| {
        let mut reasons = walk.groups.iter().map(|group| group.reason);
        let mut alone = walk.not_read.iter().map(|doubt| doubt.reason.as_str());
        reasons.any(|it| it == reason) || alone.any(|it| it == reason)
    };
    let error = |code, message: &str, next: &str| {
        Err(CiphoundError::new(code, format!("{title} {message}"), next))
    };
    if is("it could not be opened") {
        return error("unreadable", "cannot be read", "Check its rights.");
    }
    if is("it is larger than 1 MB") && !kinds::is_prose(&path.to_string_lossy()) {
        return Ok(());
    }
    if is(PRIVATE) {
        let next = "Give its certificate, or its public key.";
        return error(
            "private_key",
            "is a private key: ciphound never opens one",
            next,
        );
    }
    error(
        "unknown_file",
        "is not a kind of file that ciphound reads",
        "It reads the settings of servers, certificates, public keys, code and CBOMs.",
    )
}
