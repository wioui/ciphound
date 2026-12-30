//! Ask a TLS server a few questions, and read what it answers.
//!
//! | # | What is sent | What it tells |
//! |---|---|---|
//! | 1 | What a client of today sends, with a full handshake | What a visitor gets |
//! | 2 | TLS 1.3, post-quantum groups only | Can it do post-quantum? |
//! | 3 | TLS 1.3, the older groups only | The control for 2 |
//! | 4 | TLS 1.2, usual suites | Is TLS 1.2 open? |
//! | 5 | TLS 1.2, weak suites only | RC4, 3DES, NULL, export, anonymous |
//! | 6, 7 | TLS 1.1, then 1.0 | Old versions |
//! | 8 | TLS 1.2, only the suites where the key of the certificate encrypts | Is this key exchange open? |
//! | 9 | TLS 1.2, only the suites with the old Diffie-Hellman | The same, and the size of its prime |
//! | 10 | The same as 4, without the old Diffie-Hellman | Is something left for a browser? |
//!
//! Question 1 uses a TLS library. A library refuses to offer what is old, so the other questions are
//! written here, byte by byte. They need no cryptography: the answer to them is in clear.
//!
//! An answer names one suite, the one that the server prefers. Questions 8 and 9 only offer what a
//! good first choice hides. Question 10 is rare: only when 1 was refused, and 4 got Diffie-Hellman.

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, version};

use crate::clean;
use crate::look::bytes::Bytes;
use crate::look::mail;
use crate::look::names::{self, Agreement};
use crate::net::{Connection, Failure, Network};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Question {
    Visitor = 1,
    PostQuantum,
    OlderGroups,
    Tls12,
    WeakSuites,
    Tls11,
    Tls10,
    RsaExchange,
    FiniteField,
    NoFiniteField,
    /// The same as `Tls11` and `Tls10`, where the server has nothing to sign.
    Tls11Unsigned,
    Tls10Unsigned,
}

/// What a server said to one question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// It asks to start again with this group: the one it would use.
    Group(u16),
    Hello(Hello),
    /// It says no, and gives a number.
    Alert(u8),
    /// It says yes, then no: a Red Hat 9 without SHA-1 cannot sign its answer of TLS 1.0.
    Stopped(u8),
    /// This port speaks SSH.
    Ssh,
    /// Not TLS, or not an answer to our question. In a few printable words.
    Other(String),
    /// Connected, then nothing that we can read.
    Failed(Failure),
    /// No connection at all.
    NotOpen(Failure),
}

/// What a server chose, and the certificates that it sent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hello {
    pub version: u16,
    pub suite: u16,
    pub group: Option<u16>,
    /// The size of its prime, for a Diffie-Hellman without a group number.
    pub prime_bits: Option<usize>,
    pub certificates: Vec<Vec<u8>>,
}

// --- questions 2 to 10: the message --------------------------------------------------------------

/// For the servers that sign their answer. The last two only exist in old ones.
const SIGNATURES: [u16; 16] = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0603, 0x0806, 0x0601, 0x0807, 0x0808, 0x0904,
    0x0905, 0x0906, 0x0203, 0x0201,
];

fn numbers(values: impl IntoIterator<Item = u16>) -> Vec<u8> {
    values.into_iter().flat_map(u16::to_be_bytes).collect()
}

/// Content after its size. Our messages are far from the limit of 65535 bytes.
fn sized(content: &[u8]) -> Vec<u8> {
    let size = content.len() as u16;
    [&size.to_be_bytes()[..], content].concat()
}

fn extension(number: u16, content: &[u8]) -> Vec<u8> {
    [&number.to_be_bytes()[..], &sized(content)].concat()
}

/// The first message of a client. `name` is None when the server was given by its address.
pub fn client_hello(question: Question, name: Option<&str>, random: &[u8; 64]) -> Vec<u8> {
    let is_old = |suite: &&(u16, &str)| suite.1.ends_with("_SHA") || suite.1.ends_with("_MD5");
    let has_nothing = |suite: &&(u16, &str)| {
        ["NULL", "anon", "EXPORT"]
            .iter()
            .any(|word| suite.1.contains(word))
    };
    let of = |suites: &[(u16, &str)]| suites.iter().map(|(number, _)| *number).collect();
    let with = |agreement: Agreement| {
        let usual = names::USUAL_SUITES.iter();
        let suites = usual.filter(|suite| names::agreement(suite.1) == agreement);
        suites.map(|(number, _)| *number).collect()
    };
    let (version, suites): (u16, Vec<u16>) = match question {
        Question::Visitor | Question::PostQuantum | Question::OlderGroups => {
            (0x0303, of(&names::TLS13_SUITES))
        }
        Question::Tls12 => (0x0303, of(&names::USUAL_SUITES)),
        Question::WeakSuites => (0x0303, of(&names::WEAK_SUITES)),
        Question::RsaExchange => (0x0303, with(Agreement::Rsa)),
        Question::FiniteField => (0x0303, with(Agreement::FiniteField)),
        Question::NoFiniteField => {
            let mut suites: Vec<u16> = with(Agreement::Curve);
            suites.extend(with(Agreement::Rsa));
            (0x0303, suites)
        }
        Question::Tls11Unsigned | Question::Tls10Unsigned => {
            let version = match question {
                Question::Tls11Unsigned => 0x0302,
                _ => 0x0301,
            };
            let all = names::USUAL_SUITES.iter().chain(&names::WEAK_SUITES);
            let all = all.filter(is_old).filter(|suite| !has_nothing(suite));
            let unsigned = all.filter(|suite| names::agreement(suite.1) == Agreement::Rsa);
            (version, unsigned.map(|(number, _)| *number).collect())
        }
        Question::Tls11 | Question::Tls10 => {
            let version = if question == Question::Tls11 {
                0x0302
            } else {
                0x0301
            };
            let usual = names::USUAL_SUITES.iter().filter(is_old);
            let weak = names::WEAK_SUITES
                .iter()
                .filter(is_old)
                .filter(|suite| !has_nothing(suite));
            (
                version,
                usual.chain(weak).map(|(number, _)| *number).collect(),
            )
        }
    };
    let is_tls13 = question <= Question::OlderGroups;

    let mut extensions = Vec::new();
    if let Some(name) = name {
        let name = [&[0][..], &sized(name.as_bytes())].concat();
        extensions.extend(extension(0, &sized(&name)));
    }
    let groups = match question {
        Question::PostQuantum => names::POST_QUANTUM_GROUPS.to_vec(),
        Question::Visitor | Question::OlderGroups => names::OLDER_GROUPS.to_vec(),
        _ => vec![
            0x001D, 0x0017, 0x0018, 0x0019, 0x001E, 0x001A, 0x001B, 0x001C, 0x0016,
        ],
    };
    extensions.extend(extension(10, &sized(&numbers(groups))));
    if is_tls13 {
        extensions.extend(extension(13, &sized(&numbers(SIGNATURES))));
        extensions.extend(extension(43, &[2, 3, 4]));
        extensions.extend(extension(45, &[1, 1]));
        // No key at all: the server has to name the group that it wants.
        extensions.extend(extension(51, &sized(&[])));
    } else {
        extensions.extend(extension(11, &[1, 0]));
        if version == 0x0303 {
            extensions.extend(extension(13, &sized(&numbers(SIGNATURES))));
        }
        extensions.extend(extension(23, &[]));
        extensions.extend(extension(0xff01, &[0]));
    }

    let (random, session) = random.split_at(32);
    let session = if is_tls13 { session } else { &[] };
    let start = [
        &version.to_be_bytes()[..],
        random,
        &[session.len() as u8],
        session,
        &sized(&numbers(suites)),
        &[1, 0],
    ]
    .concat();
    // Some old load balancers never answer a message of 256 to 511 bytes: RFC 7685.
    let size = 4 + start.len() + 2 + extensions.len();
    if (256..512).contains(&size) {
        extensions.extend(extension(21, &vec![0; (512 - size).saturating_sub(4)]));
    }
    let body = [start, sized(&extensions)].concat();
    let size = (body.len() as u32).to_be_bytes();
    let message = [&[1][..], &size[1..], &body].concat();
    // The version of the envelope stays at 1.0, as every client does.
    [&[22, 3, 1][..], &sized(&message)].concat()
}

// --- questions 2 to 10: the answer ---------------------------------------------------------------

/// The random number that means "start again": RFC 9846, section 4.1.3.
const RETRY: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];
/// RFC 9846 allows 256 bytes more than 2^14, and TLS 1.2 allowed 2048.
const LARGEST_RECORD: usize = (1 << 14) + 2048;

/// What the bytes received so far say, or None when more is needed.
pub fn read_answer(bytes: &[u8]) -> Option<Answer> {
    let (messages, end) = open_records(bytes);
    let mut hello = None;
    let mut rest = Bytes(&messages);
    while let (Some(kind), Some(body)) = (rest.number(1), rest.sized(3)) {
        match (kind, &mut hello) {
            (2, None) => match read_server_hello(body) {
                Some(Answer::Hello(found)) if found.version != 0x0304 => hello = Some(found),
                Some(answer) => return Some(answer),
                None => return Some(Answer::Other("a damaged answer".to_owned())),
            },
            (11, Some(hello)) => hello.certificates = read_certificates(body),
            (12, Some(hello)) => read_key_exchange(body, hello),
            (14, Some(_)) => return hello.map(Answer::Hello),
            (_, Some(_)) => {}
            (_, None) => return Some(Answer::Other("an unexpected message".to_owned())),
        }
    }
    match end {
        End::Alert(number) => Some(match hello {
            Some(_) => Answer::Stopped(number),
            None => Answer::Alert(number),
        }),
        End::NotTls => Some(match hello {
            Some(hello) => Answer::Hello(hello),
            None => not_tls(bytes)?,
        }),
        End::More => None,
    }
}

/// The same, when nothing more will come. A hello alone already says what the server accepts.
pub fn read_last_answer(bytes: &[u8], failure: Failure) -> Answer {
    if let Some(answer) = read_answer(bytes) {
        return answer;
    }
    let (messages, end) = open_records(bytes);
    let mut rest = Bytes(&messages);
    if let (Some(2), Some(body)) = (rest.number(1), rest.sized(3))
        && let Some(answer) = read_server_hello(body)
    {
        return answer;
    }
    match clean::quoted(bytes) {
        Some(said) if matches!(end, End::NotTls) => Answer::Other(said),
        _ => Answer::Failed(failure),
    }
}

enum End {
    Alert(u8),
    NotTls,
    More,
}

/// The messages inside the records, and what stopped the reading.
fn open_records(bytes: &[u8]) -> (Vec<u8>, End) {
    let mut messages = Vec::new();
    let mut rest = Bytes(bytes);
    loop {
        match rest.0 {
            [] => return (messages, End::More),
            [20..=23, 3, ..] | [20..=23] => {}
            _ => return (messages, End::NotTls),
        }
        let kind = rest.number(1);
        let _version = rest.number(2);
        let Some(size) = rest.number(2) else {
            return (messages, End::More);
        };
        if size > LARGEST_RECORD {
            return (messages, End::NotTls);
        }
        let Some(content) = rest.take(size) else {
            return (messages, End::More);
        };
        match (kind, content) {
            (Some(21), [_, number, ..]) => return (messages, End::Alert(*number)),
            (Some(22), _) => messages.extend(content),
            // Encrypted, or nothing to read.
            _ => {}
        }
    }
}

/// What a server that does not speak TLS said, or None when more is needed to know.
fn not_tls(bytes: &[u8]) -> Option<Answer> {
    if b"SSH-".starts_with(bytes) {
        return None;
    }
    if bytes.starts_with(b"SSH-") || bytes.windows(5).any(|part| part == b"\nSSH-") {
        return Some(Answer::Ssh);
    }
    match clean::quoted(bytes) {
        // A sentence can come in pieces.
        Some(_) if !bytes.contains(&b'\n') && bytes.len() < 200 => None,
        Some(said) => Some(Answer::Other(said)),
        None => Some(Answer::Other("something that is not TLS".to_owned())),
    }
}

fn read_server_hello(mut body: Bytes<'_>) -> Option<Answer> {
    let mut version = body.u16()?;
    let random = body.take(32)?;
    let _session = body.sized(1)?;
    let suite = body.u16()?;
    let _compression = body.number(1)?;
    let mut group = None;
    // Old servers send no extension at all.
    if let Some(mut extensions) = body.sized(2) {
        while let (Some(number), Some(mut content)) = (extensions.number(2), extensions.sized(2)) {
            match number {
                43 => version = content.u16()?,
                51 => group = content.u16(),
                _ => {}
            }
        }
    }
    if random == RETRY {
        return Some(match group {
            Some(group) => Answer::Group(group),
            None => Answer::Other("a retry without a group".to_owned()),
        });
    }
    if names::version(version).is_none() || names::suite(suite).is_none() {
        return Some(Answer::Other("a choice that nobody offered".to_owned()));
    }
    Some(Answer::Hello(Hello {
        version,
        suite,
        group,
        ..Hello::default()
    }))
}

fn read_certificates(mut body: Bytes<'_>) -> Vec<Vec<u8>> {
    let mut certificates = Vec::new();
    if let Some(mut list) = body.sized(3) {
        while let Some(certificate) = list.sized(3) {
            certificates.push(certificate.0.to_vec());
        }
    }
    certificates
}

fn read_key_exchange(mut body: Bytes<'_>, hello: &mut Hello) {
    let suite = names::suite(hello.suite).unwrap_or_default();
    match names::agreement(suite) {
        // 3 means "a curve that has a name".
        Agreement::Curve if body.number(1) == Some(3) => hello.group = body.u16(),
        Agreement::FiniteField => {
            let prime = body.sized(2).map_or(&[][..], |prime| prime.0);
            let start = prime.iter().position(|byte| *byte != 0);
            hello.prime_bits = start.map(|start| {
                let prime = &prime[start..];
                prime.len() * 8 - prime[0].leading_zeros() as usize
            });
        }
        _ => {}
    }
}

fn random() -> [u8; 64] {
    let mut bytes = [0; 64];
    // Nothing here is secret: without a random number, the question is still the same.
    let _ = aws_lc_rs::default_provider().secure_random.fill(&mut bytes);
    bytes
}

/// A connection where the next message is the first one of TLS.
fn open(network: &Network, address: SocketAddr, until: Instant) -> io::Result<Connection> {
    let mut connection = network.open(address, until)?;
    mail::start(&mut connection, address.port())?;
    Ok(connection)
}

/// Ask one of the questions 2 to 10.
pub fn ask(
    network: &Network,
    address: SocketAddr,
    name: Option<&str>,
    question: Question,
    until: Instant,
) -> Answer {
    let mut connection = match open(network, address, until) {
        Ok(connection) => connection,
        Err(error) => return Answer::NotOpen(Failure::from(&error)),
    };
    let mut bytes = Vec::new();
    if let Err(error) = connection.write_all(&client_hello(question, name, &random())) {
        return Answer::Failed(Failure::from(&error));
    }
    let mut buffer = [0; 4096];
    loop {
        let failure = match connection.read(&mut buffer) {
            Ok(0) => Failure::Cut,
            Ok(size) => {
                bytes.extend(&buffer[..size]);
                match read_answer(&bytes) {
                    Some(answer) => return answer,
                    None => continue,
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => Failure::from(&error),
        };
        return read_last_answer(&bytes, failure);
    }
}

/// Question 2 with other groups: which one of these would the server use?
pub fn ask_groups(
    network: &Network,
    address: SocketAddr,
    name: Option<&str>,
    groups: &[u16],
    until: Instant,
) -> Answer {
    let hello = hello_with(name, groups, &SIGNATURES, &[]);
    let mut connection = match open(network, address, until) {
        Ok(connection) => connection,
        Err(error) => return Answer::NotOpen(Failure::from(&error)),
    };
    let mut bytes = Vec::new();
    if let Err(error) = connection.write_all(&hello) {
        return Answer::Failed(Failure::from(&error));
    }
    let mut buffer = [0; 4096];
    loop {
        let failure = match connection.read(&mut buffer) {
            Ok(0) => Failure::Cut,
            Ok(size) => {
                bytes.extend(&buffer[..size]);
                match read_answer(&bytes) {
                    Some(answer) => return answer,
                    None => continue,
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => Failure::from(&error),
        };
        return read_last_answer(&bytes, failure);
    }
}

/// What a server does after its hello, for a visitor who takes only some signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flight {
    /// The rest of its answer came, too long to be a refusal: it holds a certificate.
    Sent,
    /// It said no, before its hello or just after.
    Refused,
    Unclear,
}

/// A refusal after the hello is one short encrypted record: 19 bytes in OpenSSL, Go and rustls.
const REFUSAL_AT_MOST: usize = 64;
/// The smallest certificate, with its signature and the end of the handshake, is far longer.
const CERTIFICATE_AT_LEAST: usize = 200;

/// The size of the encrypted records, as their headers say it.
fn encrypted_size(bytes: &[u8]) -> usize {
    let mut rest = Bytes(bytes);
    let mut total = 0;
    while let (Some(kind @ 20..=23), Some(_), Some(size)) =
        (rest.number(1), rest.number(2), rest.number(2))
    {
        if size > LARGEST_RECORD {
            break;
        }
        if kind == 23 {
            total += size;
        }
        if rest.take(size).is_none() {
            break;
        }
    }
    total
}

/// Does the server have a certificate for a visitor who takes only these signatures?
///
/// The hello holds a key for X25519, so the server answers in one time. Some servers choose their
/// certificate after their hello: only what comes after it says if they go on.
pub fn ask_signatures(
    network: &Network,
    address: SocketAddr,
    name: Option<&str>,
    without: &[u16],
    until: Instant,
) -> Flight {
    let left: Vec<u16> = SIGNATURES
        .into_iter()
        .filter(|signature| !without.contains(signature))
        .collect();
    // Only X25519: with another group in the list, a server can ask to start again before it
    // chooses its certificate. Any 32 bytes are a key of X25519, and nobody finishes this exchange.
    let random = random();
    let share = [&[0x00, 0x1d][..], &sized(&random[..32])].concat();
    let hello = hello_with(name, &[0x001d], &left, &share);
    let Ok(mut connection) = open(network, address, until) else {
        return Flight::Unclear;
    };
    if connection.write_all(&hello).is_err() {
        return Flight::Unclear;
    }
    let mut bytes = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        // A server that says no closes. One that is only slow says nothing about its certificate.
        let (is_over, is_closed) = match connection.read(&mut buffer) {
            Ok(0) => (true, true),
            Ok(size) => {
                bytes.extend(&buffer[..size]);
                (false, false)
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => (true, Failure::from(&error) == Failure::Cut),
        };
        match read_answer(&bytes) {
            Some(Answer::Hello(_)) => match encrypted_size(&bytes) {
                size if size >= CERTIFICATE_AT_LEAST => return Flight::Sent,
                1..=REFUSAL_AT_MOST if is_closed => return Flight::Refused,
                _ if is_over => return Flight::Unclear,
                _ => {}
            },
            Some(Answer::Alert(_) | Answer::Stopped(_)) => return Flight::Refused,
            Some(_) => return Flight::Unclear,
            None if is_over => return Flight::Unclear,
            None => {}
        }
        if bytes.len() > 2 * LARGEST_RECORD {
            return Flight::Unclear;
        }
    }
}

/// A hello of TLS 1.3 alone, with these groups, these signatures and this key.
fn hello_with(name: Option<&str>, groups: &[u16], signatures: &[u16], share: &[u8]) -> Vec<u8> {
    let mut extensions = Vec::new();
    if let Some(name) = name {
        let name = [&[0][..], &sized(name.as_bytes())].concat();
        extensions.extend(extension(0, &sized(&name)));
    }
    extensions.extend(extension(10, &sized(&numbers(groups.iter().copied()))));
    extensions.extend(extension(13, &sized(&numbers(signatures.iter().copied()))));
    extensions.extend(extension(43, &[2, 3, 4]));
    extensions.extend(extension(45, &[1, 1]));
    extensions.extend(extension(51, &sized(share)));
    let random = random();
    let (random, session) = random.split_at(32);
    let suites = numbers(names::TLS13_SUITES.iter().map(|(number, _)| *number));
    let start = [
        &[3, 3][..],
        random,
        &[session.len() as u8],
        session,
        &sized(&suites),
        &[1, 0],
    ]
    .concat();
    // The same padding as in `client_hello`.
    let size = 4 + start.len() + 2 + extensions.len();
    if (256..512).contains(&size) {
        extensions.extend(extension(21, &vec![0; (512 - size).saturating_sub(4)]));
    }
    let body = [start, sized(&extensions)].concat();
    let size = (body.len() as u32).to_be_bytes();
    let message = [&[1][..], &size[1..], &body].concat();
    [&[22, 3, 1][..], &sized(&message)].concat()
}

// --- question 1 ----------------------------------------------------------------------------------

/// Keeps the certificates that a server sends, whatever they are.
///
/// It reads and does not trust: nothing is sent to this server after the handshake, so nothing
/// depends on who it is. An expired certificate is an answer, not an error.
#[derive(Debug, Default)]
struct Witness {
    certificates: Mutex<Vec<Vec<u8>>>,
}

impl ServerCertVerifier for Witness {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let sent = std::iter::once(end_entity).chain(intermediates);
        let sent = sent.map(|certificate| certificate.to_vec()).collect();
        *self
            .certificates
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = sent;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // The order of browsers, then what only private authorities use.
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ]
    }
}

/// Connect as a client of today does. `hybrid` is false to do it without post-quantum: the first
/// message is then small.
pub fn visit(
    network: &Network,
    address: SocketAddr,
    name: &ServerName<'_>,
    hybrid: bool,
    until: Instant,
) -> Answer {
    let mut connection = match open(network, address, until) {
        Ok(connection) => connection,
        Err(error) => return Answer::NotOpen(Failure::from(&error)),
    };
    let witness = Arc::new(Witness::default());
    let mut client = match client(name, hybrid, Arc::clone(&witness)) {
        Ok(client) => client,
        Err(error) => return Answer::Other(clean::text(&error.to_string(), 80)),
    };
    let done = client.complete_io(&mut connection);
    let certificates = std::mem::take(
        &mut *witness
            .certificates
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
    );
    // A server that wants the certificate of the client can end here. We know enough by then.
    if (done.is_ok() || !certificates.is_empty())
        && let Some(version) = client.protocol_version()
        && let Some(suite) = client.negotiated_cipher_suite()
    {
        let group = client.negotiated_key_exchange_group();
        client.send_close_notify();
        let _ = client.write_tls(&mut connection);
        return Answer::Hello(Hello {
            version: u16::from(version),
            suite: u16::from(suite.suite()),
            group: group.map(|group| u16::from(group.name())),
            prime_bits: None,
            certificates,
        });
    }
    let Err(error) = done else {
        return Answer::Other("a handshake without a certificate".to_owned());
    };
    match error.get_ref().and_then(|inner| inner.downcast_ref()) {
        Some(rustls::Error::AlertReceived(alert)) => Answer::Alert(u8::from(*alert)),
        // The library read something, and it was not an answer for a client of today.
        Some(_) => match read_last_answer(&connection.first, Failure::Cut) {
            Answer::Ssh => Answer::Ssh,
            Answer::Other(said) => Answer::Other(said),
            _ => Answer::Other("an answer that a client of today refuses".to_owned()),
        },
        None => Answer::Failed(Failure::from(&error)),
    }
}

fn client(
    name: &ServerName<'_>,
    hybrid: bool,
    witness: Arc<Witness>,
) -> Result<ClientConnection, rustls::Error> {
    use aws_lc_rs::kx_group;
    let mut groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    if !hybrid {
        groups.remove(0);
    }
    let provider = CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&version::TLS13, &version::TLS12])?
        .dangerous()
        .with_custom_certificate_verifier(witness)
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    ClientConnection::new(Arc::new(config), name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUESTIONS: [Question; 8] = [
        Question::PostQuantum,
        Question::OlderGroups,
        Question::Tls12,
        Question::WeakSuites,
        Question::Tls11,
        Question::Tls10,
        Question::RsaExchange,
        Question::FiniteField,
    ];

    /// Every size in the message is the size of what follows.
    #[test]
    fn our_messages_are_well_made() {
        let long = format!("{}.example", "a".repeat(63));
        for question in QUESTIONS {
            for name in [None, Some("shop.example"), Some(long.as_str())] {
                let bytes = client_hello(question, name, &[7; 64]);
                assert_eq!(bytes[..3], [22, 3, 1]);
                let mut rest = Bytes(&bytes[3..]);
                let mut record = rest.sized(2).expect("a record");
                assert!(rest.0.is_empty());
                assert!(!(256..512).contains(&record.0.len()), "{question:?}");
                assert_eq!(record.number(1), Some(1));
                let mut body = record.sized(3).expect("a message");
                assert!(record.0.is_empty());
                let version = body.u16().expect("a version");
                assert_eq!(body.take(32), Some(&[7; 32][..]));
                let session = body.sized(1).expect("a session").0.len();
                assert_eq!(
                    session,
                    if question <= Question::OlderGroups {
                        32
                    } else {
                        0
                    }
                );
                let suites = body.sized(2).expect("suites").0;
                assert_eq!(suites.len() % 2, 0);
                assert!(!suites.is_empty(), "{question:?}");
                assert_eq!(body.sized(1).expect("compressions").0, [0]);
                let mut extensions = body.sized(2).expect("extensions");
                assert!(body.0.is_empty());
                let mut seen = Vec::new();
                while !extensions.0.is_empty() {
                    seen.push(extensions.u16().expect("a number"));
                    let content = extensions.sized(2).expect("an extension");
                    if seen.last() == Some(&0) {
                        assert_eq!(content.0[5..], *name.expect("a name").as_bytes());
                    }
                }
                assert_eq!(seen.contains(&0), name.is_some());
                assert_eq!(seen.contains(&43), question <= Question::OlderGroups);
                let expected = match question {
                    Question::Tls11 => 0x0302,
                    Question::Tls10 => 0x0301,
                    _ => 0x0303,
                };
                assert_eq!(version, expected);
            }
        }
    }

    #[test]
    fn what_is_not_tls_is_named() {
        let other = |text: &str| Some(Answer::Other(text.to_owned()));
        assert_eq!(read_answer(b""), None);
        assert_eq!(read_answer(b"SS"), None);
        assert_eq!(read_answer(b"SSH-2.0-OpenSSH_10.7\r\n"), Some(Answer::Ssh));
        assert_eq!(read_answer(b"Hello\r\nSSH-2.0-x\r\n"), Some(Answer::Ssh));
        assert_eq!(
            read_answer(b"HTTP/1.1 400 Bad Request\r\n"),
            other("\"HTTP/1.1 400 Bad Request\"")
        );
        assert_eq!(read_answer(b"220 mail.exam"), None);
        assert_eq!(
            Some(read_last_answer(b"220 mail.exam", Failure::Cut)),
            other("\"220 mail.exam\"")
        );
        assert_eq!(
            read_answer(b"\x1b[2J\x07\r\n"),
            other("something that is not TLS")
        );
        assert_eq!(
            read_answer(&[0xff; 100]),
            other("something that is not TLS")
        );
    }

    #[test]
    fn an_alert_is_an_answer() {
        assert_eq!(
            read_answer(&[21, 3, 3, 0, 2, 2, 40]),
            Some(Answer::Alert(40))
        );
        assert_eq!(read_answer(&[21, 3, 3, 0, 2, 2]), None);
        let cut = read_last_answer(&[21, 3, 3], Failure::Cut);
        assert_eq!(cut, Answer::Failed(Failure::Cut));
    }

    #[test]
    fn the_size_of_a_prime() {
        let mut hello = Hello {
            suite: 0x0033,
            ..Hello::default()
        };
        for (prime, bits) in [
            (vec![0x80; 128], Some(1024)),
            ([vec![0, 0], vec![0xff; 256]].concat(), Some(2048)),
            (vec![1], Some(1)),
            (vec![0; 9], None),
        ] {
            read_key_exchange(Bytes(&sized(&prime)), &mut hello);
            assert_eq!(hello.prime_bits, bits);
        }
    }
}
