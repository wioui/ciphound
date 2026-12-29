//! The objects every part shares: what was seen, what it means, how to repair it.
//!
//! `look` makes the uses, `judge` the answers, and `report` shows them.

use std::fmt;
use std::net::IpAddr;

use jiff::civil::Date;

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
}

impl Standing {
    pub fn word(self) -> &'static str {
        match self {
            Self::Chosen => "chosen",
            Self::Offered => "offered",
        }
    }
}

/// A port of a server.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Place {
    pub host: String,
    pub port: u16,
    /// The one that answered.
    pub address: Option<IpAddr>,
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// What a person needs to know about a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// "WE1", "www.example.com".
    pub name: String,
    /// "Google Trust Services", or nothing.
    pub owner: String,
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
        }
    }
}

/// What answers at a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Service {
    Tls,
    Ssh,
}

impl Service {
    pub fn word(self) -> &'static str {
        match self {
            Self::Tls => "TLS",
            Self::Ssh => "SSH",
        }
    }
}

/// Everything one port told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub service: Service,
    pub place: Place,
    /// How an SSH server names itself. It can change at each connection: shown, never compared.
    pub greeting: Option<String>,
    /// The addresses that answer a small first message, and cut the larger one of a browser.
    pub cuts_browsers: Vec<Option<IpAddr>>,
    pub uses: Vec<Use>,
    pub not_read: Vec<NotRead>,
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
            Self::Plan => "to plan",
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
    pub sources: Vec<Source>,
}

/// Everything that ciphound says about a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The server, as somebody named it: "example.com", "example.com:22".
    pub target: String,
    pub day: Date,
    /// The day of the rules.
    pub rules: Date,
    pub ports: Vec<Judged>,
    pub fixes: Vec<Fix>,
    pub events: Vec<Event>,
}
