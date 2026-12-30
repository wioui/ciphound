//! Plays the servers of `tests/answers`: each one says again what a real one said.
//!
//! A server is a file. Its addresses are invented, and the network of a test leads them to this
//! machine: each connection has its own small server, that knows which question it hears.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use std::{fs, thread};

use ciphound::look::names;
use ciphound::look::tls::{Hello, Question, client_hello};
use ciphound::net::Network;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, TrustAnchor};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{RootCertStore, ServerConfig, ServerConnection, SignatureAlgorithm, SignatureScheme};
use toml::{Table, Value};

/// What comes back when somebody connects, or asks one question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// The number of the question. 0 speaks first, and None answers every other question.
    pub to: Option<u8>,
    pub bytes: Vec<u8>,
    pub then: Then,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Then {
    Cut,
    Wait,
    Repeat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    pub number: u16,
    /// Only at this address of the server.
    pub only: Option<IpAddr>,
    /// Nobody answers there, not even with a refusal.
    pub is_lost: bool,
    /// A first message longer than this is cut.
    pub largest: Option<usize>,
    /// Each question is cut the first time.
    pub is_unlucky: bool,
    /// What a client of today gets. The answer is encrypted, so the handshake is played for real.
    pub visit: Option<Hello>,
    /// The first one that fits a question is the answer.
    pub says: Vec<Said>,
    /// What a server of mail says in clear, one line for each one that it hears. TLS comes after.
    pub in_clear: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub host: String,
    pub addresses: Vec<IpAddr>,
    /// Authorities that are public in this world.
    pub roots: Vec<Vec<u8>>,
    pub ports: Vec<Port>,
}

/// Everything that the servers heard: where, and the first message.
pub type Heard = Arc<Mutex<Vec<(SocketAddr, Vec<u8>)>>>;

// --- from a file ---------------------------------------------------------------------------------

pub fn answers() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/answers")
}

/// Every server of `tests/answers`, by name.
pub fn servers() -> Vec<Server> {
    let mut files: Vec<PathBuf> = Vec::new();
    for folder in ["recorded", "written"] {
        let folder = fs::read_dir(answers().join(folder)).expect("a folder of answers");
        files.extend(folder.map(|entry| entry.expect("a file").path()));
    }
    files.sort();
    let texts: Vec<Table> = files
        .iter()
        .map(|file| {
            let text = fs::read_to_string(file).expect("a text");
            text.parse()
                .unwrap_or_else(|error| panic!("{}: {error}", file.display()))
        })
        .collect();
    let mut servers: Vec<Server> = texts.iter().map(|text| server(text, &texts)).collect();
    servers.sort_by(|a, b| a.host.cmp(&b.host));
    servers
}

fn text<'a>(table: &'a Table, key: &str) -> Option<&'a str> {
    table.get(key).map(|value| value.as_str().expect(key))
}

fn texts(table: &Table, key: &str) -> Vec<String> {
    let list = table.get(key).and_then(Value::as_array);
    let texts = list.into_iter().flatten();
    texts
        .map(|value| value.as_str().expect(key).to_owned())
        .collect()
}

fn tables<'a>(table: &'a Table, key: &str) -> impl Iterator<Item = &'a Table> + use<'a> {
    let list = table.get(key).and_then(Value::as_array);
    let list = list.into_iter().flatten();
    list.map(|value| value.as_table().expect("a table"))
}

fn number(table: &Table, key: &str) -> Option<usize> {
    let number = table.get(key)?.as_integer()?;
    Some(usize::try_from(number).expect(key))
}

/// Bytes in hexadecimal, with spaces and new lines anywhere.
pub fn from_hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_digit(16).expect("a digit") as u8)
        .collect();
    let (pairs, []) = digits.as_chunks::<2>() else {
        panic!("half a byte");
    };
    pairs.iter().map(|[high, low]| high << 4 | low).collect()
}

fn server(file: &Table, all: &[Table]) -> Server {
    let host = text(file, "host").expect("a host").to_owned();
    let mut addresses = texts(file, "addresses");
    if addresses.is_empty() {
        addresses.push("192.0.2.1".to_owned());
    }
    let mut server = Server {
        addresses: addresses
            .iter()
            .map(|address| address.parse().expect("an address"))
            .collect(),
        roots: texts(file, "roots")
            .iter()
            .map(|root| from_hex(root))
            .collect(),
        ports: Vec::new(),
        host,
    };
    for entry in tables(file, "port") {
        let mut found = port(entry);
        // What another server says, on this port.
        if let Some(name) = text(entry, "same_as") {
            let mut others = all.iter();
            let other = others.find(|other| text(other, "host") == Some(name));
            let other = self::server(other.expect(name), all);
            found.visit.clone_from(&other.ports[0].visit);
            found.says.extend(other.ports[0].says.clone());
            server.roots.extend(other.roots);
        }
        server.ports.push(found);
    }
    server
}

fn port(entry: &Table) -> Port {
    let mut says: Vec<Said> = tables(entry, "says")
        .map(|said| Said {
            to: number(said, "to").map(|to| to as u8),
            bytes: match text(said, "text") {
                Some(text) => text.as_bytes().to_vec(),
                None => from_hex(text(said, "bytes").unwrap_or_default()),
            },
            then: match text(said, "then") {
                None | Some("cut") => Then::Cut,
                Some("wait") => Then::Wait,
                Some("repeat") => Then::Repeat,
                Some(other) => panic!("then {other}?"),
            },
        })
        .collect();
    let cuts = entry.get("cuts").and_then(Value::as_array);
    says.extend(cuts.into_iter().flatten().map(|to| Said {
        to: to.as_integer().map(|to| to as u8),
        bytes: Vec::new(),
        then: Then::Cut,
    }));
    if let Some(greeting) = text(entry, "ssh") {
        says.push(Said {
            to: Some(0),
            bytes: ssh(
                greeting,
                &texts(entry, "key_exchanges"),
                &texts(entry, "host_keys"),
                &texts(entry, "ciphers"),
                &texts(entry, "macs"),
            ),
            then: Then::Wait,
        });
    }
    Port {
        number: number(entry, "number").expect("a number") as u16,
        only: text(entry, "only").map(|only| only.parse().expect("an address")),
        is_lost: entry.get("lost").and_then(Value::as_bool) == Some(true),
        largest: number(entry, "largest"),
        is_unlucky: entry.get("unlucky").and_then(Value::as_bool) == Some(true),
        visit: entry.get("visit").and_then(Value::as_table).map(visit),
        says,
        in_clear: Vec::new(),
    }
}

fn visit(entry: &Table) -> Hello {
    let version = text(entry, "version").expect("a version");
    let suite = text(entry, "suite").expect("a suite");
    let group = text(entry, "group").expect("a group");
    let mut numbers = 0..=u16::MAX;
    let mut find = |is_it: &dyn Fn(u16) -> bool| {
        numbers = 0..=u16::MAX;
        numbers.find(|number| is_it(*number)).expect("a known name")
    };
    Hello {
        version: find(&|number| names::version(number) == Some(version)),
        suite: find(&|number| names::suite(number) == Some(suite)),
        group: Some(find(&|number| {
            names::group(number).is_some_and(|(name, _)| name == group)
        })),
        prime_bits: None,
        certificates: texts(entry, "certificates")
            .iter()
            .map(|certificate| from_hex(certificate))
            .collect(),
    }
}

/// The first bytes of an SSH server that offers these lists: RFC 4253, section 7.1.
pub fn ssh(
    greeting: &str,
    key_exchanges: &[String],
    host_keys: &[String],
    ciphers: &[String],
    macs: &[String],
) -> Vec<u8> {
    let mut content = vec![20];
    content.extend([7; 16]);
    let nothing = ["none".to_owned()];
    let lists = [
        key_exchanges,
        host_keys,
        ciphers,
        ciphers,
        macs,
        macs,
        &nothing,
        &nothing,
        &[],
        &[],
    ];
    for list in lists {
        let list = list.join(",");
        content.extend((list.len() as u32).to_be_bytes());
        content.extend(list.as_bytes());
    }
    content.extend([0; 5]);
    let padding = 8 - (content.len() + 5) % 8 + 4;
    let size = (content.len() + 1 + padding) as u32;
    let mut bytes = format!("{greeting}\r\n").into_bytes();
    bytes.extend(size.to_be_bytes());
    bytes.push(padding as u8);
    bytes.extend(content);
    bytes.extend(vec![0; padding]);
    bytes
}

// --- on the network ------------------------------------------------------------------------------

/// The public authorities of a test.
pub fn roots(certificates: &[Vec<u8>]) -> Arc<[TrustAnchor<'static>]> {
    let mut roots = RootCertStore::empty();
    for root in certificates {
        let root = CertificateDer::from(root.clone());
        roots.add(root).expect("a root");
    }
    roots.roots.into()
}

/// A network where only this server exists.
pub fn network(server: &Server) -> (Network, Heard) {
    let heard = Heard::default();
    // Only a silent server uses all the time that it has.
    let is_silent = |port: &Port| {
        let mut says = port.says.iter();
        port.is_lost || says.any(|said| said.then == Then::Wait && said.bytes.is_empty())
    };
    let patience = match server.ports.iter().any(is_silent) {
        true => Duration::from_millis(400),
        false => Duration::from_secs(5),
    };
    let resolver = {
        let server = server.clone();
        move |host: &str, port: u16| {
            if host != server.host {
                return Err(io::ErrorKind::NotFound.into());
            }
            let addresses = server.addresses.iter();
            Ok(addresses
                .map(|address| SocketAddr::new(*address, port))
                .collect())
        }
    };
    let connector = {
        let (server, heard) = (server.clone(), Arc::clone(&heard));
        let asked = Arc::<Mutex<Vec<Question>>>::default();
        move |address: &SocketAddr, patience: Duration| {
            let port = server.ports.iter().find(|port| {
                port.number == address.port() && port.only.is_none_or(|only| only == address.ip())
            });
            let port = port.ok_or(io::ErrorKind::ConnectionRefused)?.clone();
            if port.is_lost {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let here = listener.local_addr()?;
            let (address, host, heard) = (*address, server.host.clone(), Arc::clone(&heard));
            let asked = Arc::clone(&asked);
            thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("a client");
                let is_new = |question| {
                    let mut asked = asked.lock().unwrap_or_else(PoisonError::into_inner);
                    let is_new = !asked.contains(&question);
                    asked.push(question);
                    is_new
                };
                let first = port.answer(&mut stream, &host, is_new).unwrap_or_default();
                let mut heard = heard.lock().unwrap_or_else(PoisonError::into_inner);
                heard.push((address, first));
            });
            TcpStream::connect_timeout(&here, patience)
        }
    };
    let network = Network {
        resolver: Arc::new(resolver),
        connector: Arc::new(connector),
        roots: roots(&server.roots),
        patience,
        ..Network::default()
    };
    (network, heard)
}

impl Port {
    /// Serve one connection, and return what the client sent first.
    fn answer(
        &self,
        stream: &mut TcpStream,
        host: &str,
        is_new: impl Fn(Question) -> bool,
    ) -> io::Result<Vec<u8>> {
        if let Some(said) = self.says.iter().find(|said| said.to == Some(0)) {
            said.play(stream)?;
            return rest(stream);
        }
        for (at, line) in self.in_clear.iter().enumerate() {
            if at > 0 {
                let mut byte = [0];
                while byte != *b"\n" {
                    stream.read_exact(&mut byte)?;
                }
            }
            stream.write_all(line.as_bytes())?;
        }
        let first = first_record(stream)?;
        if self.largest.is_some_and(|largest| first.len() > largest) {
            return Ok(first);
        }
        let question = question(&first, host);
        if self.is_unlucky && is_new(question) {
            return Ok(first);
        }
        if let (Some(visit), Question::Visitor) = (&self.visit, question) {
            shake_hands(stream, &first, visit)?;
            rest(stream)?;
            return Ok(first);
        }
        let mut says = self.says.iter();
        let said = says.find(|said| said.to.is_none_or(|to| to == question as u8));
        let said = said.unwrap_or_else(|| panic!("{host} has no answer to {question:?}"));
        said.play(stream)?;
        rest(stream)?;
        Ok(first)
    }
}

impl Said {
    fn play(&self, stream: &mut TcpStream) -> io::Result<()> {
        stream.write_all(&self.bytes)?;
        match self.then {
            Then::Cut => stream.shutdown(Shutdown::Write),
            Then::Wait => Ok(()),
            Then::Repeat => loop {
                stream.write_all(&self.bytes)?;
            },
        }
    }
}

/// Everything until the client leaves.
fn rest(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn first_record(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; 5];
    stream.read_exact(&mut bytes)?;
    let size = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
    bytes.resize(5 + size, 0);
    stream.read_exact(&mut bytes[5..])?;
    Ok(bytes)
}

/// Our questions are known byte for byte, once their random numbers are gone. The other one comes
/// from the TLS library.
fn question(first: &[u8], host: &str) -> Question {
    let mut first = first.to_vec();
    first[11..43].fill(0);
    let session = usize::from(first[43]);
    first[44..44 + session].fill(0);
    let mut ours = [
        Question::PostQuantum,
        Question::OlderGroups,
        Question::Tls12,
        Question::WeakSuites,
        Question::Tls11,
        Question::Tls10,
        Question::RsaExchange,
        Question::FiniteField,
        Question::NoFiniteField,
        Question::Tls11Unsigned,
        Question::Tls10Unsigned,
    ]
    .into_iter();
    let name = host.parse::<IpAddr>().is_err().then_some(host);
    let is_it = |question: &Question| client_hello(*question, name, &[0; 64]) == first;
    ours.find(is_it).unwrap_or(Question::Visitor)
}

// --- question 1 ----------------------------------------------------------------------------------

/// A server that chooses what the real one chose, or X25519 when the client offers less.
fn shake_hands(stream: &mut TcpStream, first: &[u8], visit: &Hello) -> io::Result<()> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = aws_lc_rs::ALL_KX_GROUPS.to_vec();
    provider
        .kx_groups
        .retain(|group| Some(u16::from(group.name())) == visit.group);
    if visit.group == Some(0x11EC) {
        provider.kx_groups.push(aws_lc_rs::kx_group::X25519);
    }
    provider
        .cipher_suites
        .retain(|suite| u16::from(suite.suite()) == visit.suite);
    let version = match visit.version {
        0x0304 => &rustls::version::TLS13,
        _ => &rustls::version::TLS12,
    };
    let suite = names::suite(visit.suite).expect("a suite");
    let config = ServerConfig::builder_with_provider(Arc::<CryptoProvider>::new(provider))
        .with_protocol_versions(&[version])
        .expect("a version")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Certificates {
            chain: visit.certificates.clone(),
            is_rsa: suite.contains("_RSA_"),
        }));
    let mut server = ServerConnection::new(Arc::new(config)).expect("a server");
    server.read_tls(&mut &first[..])?;
    server.process_new_packets().expect("a hello");
    server.complete_io(stream)?;
    Ok(())
}

#[derive(Debug)]
struct Certificates {
    chain: Vec<Vec<u8>>,
    is_rsa: bool,
}

impl ResolvesServerCert for Certificates {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let chain = self.chain.iter().cloned().map(CertificateDer::from);
        let key = Arc::new(NoKey {
            is_rsa: self.is_rsa,
        });
        Some(Arc::new(CertifiedKey::new(chain.collect(), key)))
    }
}

/// Signs without a key. ciphound reads, and trusts nobody: it does not see the difference, and no
/// private key is in the repository.
#[derive(Debug, Clone)]
struct NoKey {
    is_rsa: bool,
}

impl SigningKey for NoKey {
    fn choose_scheme(&self, _: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        Some(Box::new(self.clone()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match self.is_rsa {
            true => SignatureAlgorithm::RSA,
            false => SignatureAlgorithm::ECDSA,
        }
    }
}

impl Signer for NoKey {
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Ok(vec![0; 64])
    }

    fn scheme(&self) -> SignatureScheme {
        match self.is_rsa {
            true => SignatureScheme::RSA_PSS_SHA256,
            false => SignatureScheme::ECDSA_NISTP256_SHA256,
        }
    }
}
