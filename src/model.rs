//! The objects every part shares: what was seen, what it means, how to repair it.
//!
//! `look` makes the uses, `judge` the answers, and `report` shows them.

use std::fmt;
use std::net::IpAddr;

use jiff::civil::Date;

use crate::look::mail;

/// One use of cryptography, as it was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Use {
    /// The name in `rules/algorithms.toml`: P-256, X25519MLKEM768, RSA-2048, TLS 1.0.
    pub algorithm: String,
    /// The name where it was seen: ecdh-sha2-nistp256.
    pub written: String,
    pub role: Role,
    pub place: Place,
    pub standing: Standing,
    /// The certificate that holds this key or this signature.
    pub certificate: Option<Certificate>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    KeyExchange,
    Signature,
    Authority,
    Encryption,
    Hash,
    Protocol,
    Library,
}

impl Role {
    pub const ALL: [Self; 7] = [
        Self::KeyExchange,
        Self::Signature,
        Self::Authority,
        Self::Encryption,
        Self::Hash,
        Self::Protocol,
        Self::Library,
    ];

    pub fn word(self) -> &'static str {
        match self {
            Self::KeyExchange => "key exchange",
            Self::Signature => "signature",
            Self::Authority => "authority",
            Self::Encryption => "encryption",
            Self::Hash => "hash",
            Self::Protocol => "protocol",
            Self::Library => "library",
        }
    }
}

/// Offered is not used: only what was chosen in a real connection is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Standing {
    Chosen,
    Offered,
    /// In a file: nothing shows that a program uses it.
    Written,
    /// Another tool says it, in its CBOM.
    Said,
}

impl Standing {
    pub fn word(self) -> &'static str {
        match self {
            Self::Chosen => "chosen",
            Self::Offered => "offered",
            Self::Written => "written",
            Self::Said => "said",
        }
    }
}

/// A port of a server, a tool of this machine, a line of a file, or an entry of a CBOM.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Place {
    /// The server. For the others, the path of the tool or of the file.
    pub host: String,
    /// 0 when it is not a server.
    pub port: u16,
    /// The one that answered.
    pub address: Option<IpAddr>,
    /// The line of the file, from 1. 0 when it is about the whole file, or not a file.
    pub line: usize,
    /// In the settings of a client, the servers that the line is for: "github.com". Empty for all.
    pub visits: String,
}

impl Place {
    /// The port, when a server of mail is there. A CBOM writes it in the name: "mail.example:993".
    pub fn mail_port(&self) -> Option<u16> {
        let port = match self.port {
            0 => self.host.rsplit_once(':')?.1.parse().ok()?,
            port => port,
        };
        mail::is_mail(port).then_some(port)
    }

    /// A tool, a file, or a line of a file.
    pub fn file(path: &str, line: usize) -> Self {
        Self {
            host: path.to_owned(),
            line,
            ..Self::default()
        }
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.port == 0 {
            return match self.line {
                0 => f.write_str(&self.host),
                line => write!(f, "{}:{line}", self.host),
            };
        }
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// What a person needs to know about a certificate.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Certificate {
    /// "WE1", "www.example.com".
    pub name: String,
    /// "Google Trust Services", or nothing.
    pub owner: String,
    /// The name of the authority that signed it, and its owner: "WE1", "Google Trust Services".
    pub issuer: String,
    pub issuer_owner: String,
    pub begins: Option<Date>,
    pub ends: Option<Date>,
    /// It leads to an authority of the public web, in the list of Mozilla.
    pub public: bool,
    /// Nobody signed it, except itself.
    pub is_root: bool,
    /// It is for other names than the one that was asked: a browser refuses it there.
    pub has_wrong_name: bool,
}

/// What could not be read, and what to do about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotRead {
    pub place: Place,
    pub what: Subject,
    /// "the server cut the connection".
    pub reason: String,
    pub next: String,
}

impl NotRead {
    /// The reason without its details, between brackets at its end: "ciphound does not read Java" for
    /// "ciphound does not read Java (3 files, such as A.java)". It is the same when a file is added.
    pub fn short(&self) -> &str {
        self.reason.split(" (").next().unwrap_or(&self.reason)
    }
}

/// What ciphound wanted to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Subject {
    /// Everything on this port.
    Port,
    /// What a client of today gets.
    Visit,
    Ipv6,
    Certificate,
    /// An authority of the public web that the server did not send.
    Authority,
    /// The same, for one that is not public.
    PrivateAuthority,
    /// The lists of SSH say "RSA", and not how long the key is.
    RsaSize,
    PostQuantum,
    Tls12,
    WeakCiphers,
    /// The key exchanges that TLS 1.2 should not use any more: with the key of the certificate, and
    /// the old Diffie-Hellman.
    OldExchanges,
    Tls11,
    Tls10,
    /// What a tool of this machine offers.
    Tool,
    /// What other users run on this machine.
    Others,
    /// A file, or a line of it.
    File,
    /// A certificate that a file of settings names, and that is somewhere else.
    Named,
    /// An entry of a CBOM.
    Entry,
}

impl Subject {
    pub fn word(self) -> &'static str {
        match self {
            Self::Port => "everything",
            Self::Visit => "what a browser gets",
            Self::Ipv6 => "the IPv6 address",
            Self::Certificate => "the certificate",
            Self::Authority | Self::PrivateAuthority => "the authority of the certificate",
            Self::RsaSize => "the size of the RSA key",
            Self::PostQuantum => "post-quantum",
            Self::Tls12 => "TLS 1.2",
            Self::WeakCiphers => "weak ciphers",
            Self::OldExchanges => "old key exchanges",
            Self::Tls11 => "TLS 1.1",
            Self::Tls10 => "TLS 1.0",
            Self::Tool => "this tool",
            Self::Others => "the programs of other users",
            Self::File => "this file",
            Self::Named => "a certificate that it names",
            Self::Entry => "this entry",
        }
    }
}

/// What answers at a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Service {
    Tls,
    Ssh,
    /// Neither: a key in a file, a hash in the code.
    Other,
}

impl Service {
    pub fn word(self) -> &'static str {
        match self {
            Self::Tls => "TLS",
            Self::Ssh => "SSH",
            Self::Other => "other",
        }
    }
}

/// How ciphound saw something.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Origin {
    /// A server answered.
    #[default]
    Server,
    /// A tool of this machine connected to ciphound.
    Tool,
    /// It is written in a file.
    File,
    /// The CBOM of another tool says it.
    Bom,
}

impl Origin {
    pub fn word(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Tool => "tool",
            Self::File => "file",
            Self::Bom => "cbom",
        }
    }
}

/// Everything one port, one tool or one file told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub origin: Origin,
    /// The program that it is, or that it is for, when something shows it: "nginx", "ssh", "python".
    pub program: Option<String>,
    /// Who alone can change it, when something shows it: the application that it is a part of.
    pub holder: Option<String>,
    pub service: Service,
    pub place: Place,
    /// How an SSH server names itself. It can change at each connection: shown, never compared.
    pub greeting: Option<String>,
    /// The addresses that answer a small first message, and cut the larger one of a browser.
    pub cuts_browsers: Vec<Option<IpAddr>>,
    /// The addresses where an old key exchange, RSA or Diffie-Hellman, is not only for old clients:
    /// TLS 1.3 is off, and nothing shows that the server prefers ECDHE.
    pub prefers_old: Vec<Option<IpAddr>>,
    pub uses: Vec<Use>,
    pub not_read: Vec<NotRead>,
}

impl Seen {
    /// A server of mail: no browser reads it.
    pub fn is_mail(&self) -> bool {
        self.service == Service::Tls && self.place.mail_port().is_some()
    }
}

/// The files of tests. Their weak settings are there on purpose: they are read, said, and never
/// counted with the others.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tests {
    pub files: usize,
    pub seen: Vec<Seen>,
}

/// What a look gives: what was seen, and short facts for the first screen.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Found {
    /// The name on the first line: "example.com", "This Mac", "./code".
    pub title: String,
    pub seen: Vec<Seen>,
    /// With their label: ("Read", "214 files").
    pub notes: Vec<(String, String)>,
    /// How many files ciphound knew how to read, also when they show nothing.
    pub read: usize,
    pub tests: Tests,
}

/// From the worst to the best.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    Weak,
    Stops,
    ReadableLater,
    Plan,
    CantTell,
    Fine,
}

impl State {
    pub const ALL: [Self; 6] = [
        Self::Weak,
        Self::Stops,
        Self::ReadableLater,
        Self::Plan,
        Self::CantTell,
        Self::Fine,
    ];

    /// For a program.
    pub fn key(self) -> &'static str {
        match self {
            Self::Weak => "weak",
            Self::Stops => "stops",
            Self::ReadableLater => "readable_later",
            Self::Plan => "plan",
            Self::CantTell => "cant_tell",
            Self::Fine => "fine",
        }
    }

    /// For a person.
    pub fn word(self) -> &'static str {
        match self {
            Self::Weak => "weak today",
            Self::Stops => "stops",
            Self::ReadableLater => "readable later",
            Self::Plan => "change one day",
            Self::CantTell => "can't tell",
            Self::Fine => "fine",
        }
    }
}

/// Where a claim comes from, and the day somebody read it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Source {
    pub url: String,
    pub read: Date,
}

/// When something is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum When {
    Day(Date),
    NextRelease,
}

/// Something will be refused, and somebody said it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub who: String,
    pub when: When,
    pub source: Source,
}

/// A use, and what the rules say about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub found: Use,
    pub state: State,
    /// In one sentence. Empty for what is fine.
    pub why: String,
    /// The flaw that comes from several things together: Terrapin.
    pub flaw: Option<String>,
    /// Who will refuse it, for `State::Stops`.
    pub changes: Vec<Change>,
    /// The proof. A name that nobody knows has none.
    pub source: Option<Source>,
}

/// One port, and an answer for each of its uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    pub seen: Seen,
    pub answers: Vec<Answer>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A setting holds it back.
    ChangeLine,
    /// The version is too old.
    Upgrade,
    /// The certificate has to be made again.
    Renew,
    /// Only someone else can change it.
    Wait,
}

impl Kind {
    pub const ALL: [Self; 4] = [Self::ChangeLine, Self::Upgrade, Self::Renew, Self::Wait];

    pub fn word(self) -> &'static str {
        match self {
            Self::ChangeLine => "change a line",
            Self::Upgrade => "upgrade",
            Self::Renew => "new certificate",
            Self::Wait => "wait",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Risk {
    Safe,
    Test,
    Ask,
}

impl Risk {
    pub const ALL: [Self; 3] = [Self::Safe, Self::Test, Self::Ask];

    pub fn word(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Test => "test it",
            Self::Ask => "your call",
        }
    }
}

/// What to do, in one sentence, then the lines to write and the commands that use them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Steps {
    pub say: String,
    pub lines: Vec<String>,
    pub then: Vec<String>,
    /// Where its maker explains it.
    pub source: Option<Source>,
}

/// One change, with all that a person needs to do it, to go back and to check it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fix {
    pub kind: Kind,
    /// The worst state that it repairs.
    pub state: State,
    /// When it is refused, for `State::Stops`.
    pub when: Option<When>,
    pub risk: Risk,
    /// "TLS 1.0 and TLS 1.1 are still accepted"
    pub title: String,
    /// The names of what it repairs.
    pub repairs: Vec<String>,
    pub place: Place,
    /// Who can do it, when it is not you.
    pub holder: Option<String>,
    pub change: Steps,
    /// The same change elsewhere, when nothing shows which product answers.
    pub others: Vec<(String, Steps)>,
    pub undo: String,
    pub source: Option<Source>,
}

/// A day to remember.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub day: Date,
    pub what: String,
    pub more: String,
    /// Something that works today is refused from this day: a small screen never hides it.
    pub is_refusal: bool,
    pub sources: Vec<Source>,
}

/// A use that a named rule does not accept, or not after a day. Never a word about the company.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    pub algorithm: String,
    pub role: Role,
    pub place: Place,
    /// "NIST IR 8547"
    pub rule: String,
    /// The day after which the rule does not accept it. None when it already does not.
    pub when: Option<Date>,
    pub source: Source,
}

/// Everything that ciphound says about a server, this machine, a folder or a CBOM.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    /// What was asked, as somebody named it: "example.com", "example.com:22", "./code". Empty for
    /// this machine. `ciphound TARGET` looks again.
    pub target: String,
    /// The name on the first line: "example.com", "This Mac".
    pub title: String,
    /// Short facts for the first screen, with their label: ("Read", "214 files").
    pub notes: Vec<(String, String)>,
    pub day: Date,
    /// The day of the rules.
    pub rules: Date,
    pub ports: Vec<Judged>,
    pub fixes: Vec<Fix>,
    pub events: Vec<Event>,
    /// The rules that somebody asked to compare with: "nist".
    pub profile: Option<String>,
    pub mismatches: Vec<Mismatch>,
    /// How many files were read. 0 for what is not a folder.
    pub read: usize,
    /// The files of tests, that no change, no date and no count is about.
    pub test_files: usize,
    pub tests: Vec<Judged>,
}
