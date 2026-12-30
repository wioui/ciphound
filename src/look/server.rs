//! A server: which ports to ask, which questions, and what the answers show.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;
use std::{fmt, thread};

use rustls::pki_types::{ServerName, TrustAnchor};

use crate::clean;
use crate::errors::{CiphoundError, Result};
use crate::look::certificate::{self, Chain, Link, Named};
use crate::look::mail;
use crate::look::names::{self, Agreement};
use crate::look::ssh;
use crate::look::tls::{self, Hello, Question};
use crate::model::{
    Certificate, NotRead, Origin, Place, Role, Seen, Service, Standing, Subject, Use,
};
use crate::net::{Failure, Network, a_few_at_once};

const SITE: u16 = 443;
const SSH: u16 = 22;
/// Connections open at the same time, for one server.
const AT_ONCE: usize = 3;
/// It can be bad luck: ask again.
const CUT: tls::Answer = tls::Answer::Failed(Failure::Cut);

/// The server that somebody named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: Option<u16>,
}

impl Target {
    /// "example.com", "example.com:8443", "[2001:db8::1]:22", or the address of a page.
    pub fn parse(word: &str) -> Result<Self> {
        let rest = word.split_once("://").map_or(word, |(_, rest)| rest);
        let rest = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        let (host, port) = split_port(rest);
        let port = match port {
            None => None,
            Some(port) => Some(port.parse().ok().filter(|port| *port > 0).ok_or_else(|| {
                CiphoundError::usage(
                    format!("\"{port}\" is not a port"),
                    "A port is a number from 1 to 65535: ciphound example.com:443",
                )
            })?),
        };
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        if host.parse::<IpAddr>().is_err() && !clean::is_host(&host) {
            let hint = if host.is_ascii() {
                "Give a name or an address: ciphound example.com"
            } else {
                "Give the ASCII form of the name, the one that starts with xn--"
            };
            let message = format!("\"{word}\" is not the name of a server");
            return Err(CiphoundError::usage(message, hint));
        }
        Ok(Self { host, port })
    }
}

/// The shortest way to name it, that `parse` reads again.
impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.port, self.host.contains(':')) {
            (None, _) => f.write_str(&self.host),
            (Some(port), false) => write!(f, "{}:{port}", self.host),
            (Some(port), true) => write!(f, "[{}]:{port}", self.host),
        }
    }
}

/// The host, and what follows its last colon. An IPv6 address has many, so it needs brackets.
fn split_port(text: &str) -> (&str, Option<&str>) {
    if text.parse::<IpAddr>().is_ok() {
        return (text, None);
    }
    if let Some((address, rest)) = text.strip_prefix('[').and_then(|text| text.split_once(']')) {
        return (address, rest.strip_prefix(':'));
    }
    match text.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (text, None),
    }
}

/// Everything that a server tells: its site and its SSH, or the port that was named.
pub fn look(target: &Target, network: &Network) -> Result<Vec<Seen>> {
    let host = target.host.as_str();
    let port = target.port.unwrap_or(SITE);
    let addresses = &network.resolve(host, port).unwrap_or_default()[..];
    if addresses.is_empty() {
        return Err(CiphoundError::new(
            "not_found",
            format!("Nothing is called {host}"),
            "Check the name, and the connection of this machine.",
        ));
    }
    let network = &match target.port {
        Some(port) if mail::is_mail(port) => network.for_mail(),
        _ => network.clone(),
    };
    let end = Instant::now() + network.total;
    let (site, ssh) = match target.port {
        Some(SSH) => (None, Some(ask_ssh(host, SSH, addresses, network, end))),
        Some(_) => (Some(ask_tls(host, addresses, network, end, AT_ONCE)), None),
        None => thread::scope(|scope| {
            let guess = end.min(Instant::now() + network.guess);
            let ssh = scope.spawn(move || ask_ssh(host, SSH, addresses, network, guess));
            let site = ask_tls(host, addresses, network, end, AT_ONCE - 1);
            (Some(site), ssh.join().ok())
        }),
    };
    let mut seen = Vec::new();
    let mut silent = Vec::new();
    for port in [site, ssh].into_iter().flatten() {
        match port {
            Port::Seen(found) => seen.push(*found),
            Port::Nothing(place, why) => silent.push((place, why)),
        }
    }
    let Some(first) = seen.first_mut() else {
        return Err(nothing(target, &silent));
    };
    // A closed port is an answer. One that says nothing can be open for others.
    first.not_read.extend(
        silent
            .into_iter()
            .filter(|(_, why)| *why != Why::Failed(Failure::Closed))
            .map(|(place, why)| NotRead {
                next: format!(
                    "If something is there, ask it from a place that can reach it: {place}"
                ),
                place,
                what: Subject::Port,
                reason: why.words(),
            }),
    );
    Ok(seen)
}

/// The error when no port told anything.
fn nothing(target: &Target, silent: &[(Place, Why)]) -> CiphoundError {
    let host = &target.host;
    match silent {
        [(place, Why::Failed(why @ (Failure::NoStartTls | Failure::NotMail)))] => {
            let next = match why {
                Failure::NoStartTls => "Give it a certificate, and turn TLS on in its settings.",
                _ => "Check the port. It can also refuse the address of this machine.",
            };
            let message = format!("{place} answers, but {}", reason(*why));
            CiphoundError::new("no_answer", message, next)
        }
        [(place, why)] if !matches!(why, Why::Failed(_)) => CiphoundError::new(
            "no_answer",
            format!(
                "{place} answers, but not as ciphound expects: {}",
                why.words()
            ),
            match why {
                Why::Refused(_) if host.parse::<IpAddr>().is_ok() => {
                    "Give the name of the site: a server can refuse a visitor who only has its address."
                }
                Why::Refused(_) => "Check the name and the port.",
                _ => "ciphound asks for TLS or SSH from the first message. Is it another port?",
            },
        ),
        [(place, why)] => CiphoundError::new(
            "no_answer",
            format!("{place} does not answer: {}", why.words()),
            "Check the name, the port and the connection.",
        ),
        _ => {
            let words: Vec<String> = silent
                .iter()
                .map(|(place, why)| format!("port {}: {}", place.port, why.words()))
                .collect();
            CiphoundError::new(
                "no_answer",
                format!("{host} does not answer. {}", words.join(", ")),
                format!("Check the name, or give another port: ciphound {host}:8443"),
            )
        }
    }
}

/// What one port gave.
enum Port {
    Seen(Box<Seen>),
    Nothing(Place, Why),
}

/// Why a port told nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Why {
    Failed(Failure),
    /// It sent something else.
    Sent(String),
    /// TLS has no such name.
    Name,
    /// TLS, and a refusal to every question.
    Refused(u8),
}

impl Why {
    fn words(&self) -> String {
        match self {
            Self::Failed(failure) => reason(*failure).to_owned(),
            Self::Sent(sent) => format!("it sent {sent}"),
            Self::Name => "a certificate cannot hold this name".to_owned(),
            // The number of "unrecognized name": RFC 6066.
            Self::Refused(112) => "it does not know this name".to_owned(),
            Self::Refused(alert) => format!("it refuses every question, with the alert {alert}"),
        }
    }
}

pub fn reason(failure: Failure) -> &'static str {
    match failure {
        Failure::Closed => "nothing listens there",
        Failure::Unreachable => "this machine has no way to it",
        Failure::Cut => "the server cut the connection",
        Failure::Silence => "no answer in time",
        Failure::Endless => "its answer never ends",
        Failure::NoStartTls => "it does not offer STARTTLS, so what it gets is not encrypted",
        Failure::NotMail => "it does not answer as a server of mail",
    }
}

fn place(host: &str, address: SocketAddr) -> Place {
    Place {
        host: host.to_owned(),
        port: address.port(),
        address: Some(address.ip()),
        ..Place::default()
    }
}

// --- SSH -----------------------------------------------------------------------------------------

/// One connection. The next address is only for when this one does not open.
fn ask_ssh(
    host: &str,
    port: u16,
    addresses: &[SocketAddr],
    network: &Network,
    end: Instant,
) -> Port {
    let mut last = None;
    for address in one_of_each(addresses) {
        let address = SocketAddr::new(address.ip(), port);
        let until = end.min(Instant::now() + network.patience);
        let place = place(host, address);
        let answer = ssh::ask(network, address, until);
        let is_open = !matches!(answer, ssh::Answer::NotOpen(_));
        let port = read_ssh(place, answer);
        if is_open {
            return port;
        }
        last = last.or(Some(port));
    }
    last.unwrap_or_else(|| {
        let place = Place {
            host: host.to_owned(),
            port,
            ..Place::default()
        };
        Port::Nothing(place, Why::Failed(Failure::Unreachable))
    })
}

fn read_ssh(place: Place, answer: ssh::Answer) -> Port {
    let (greeting, uses) = match answer {
        ssh::Answer::Offer(offer) => (offer.greeting.clone(), ssh_uses(&place, &offer)),
        ssh::Answer::Ssh1(greeting) => {
            let named = ("SSH 1".to_owned(), Role::Protocol);
            let only = as_use(&place, named, &greeting, Standing::Chosen);
            (greeting, vec![only])
        }
        ssh::Answer::Other(said) => return Port::Nothing(place, Why::Sent(said)),
        ssh::Answer::Failed(why) | ssh::Answer::NotOpen(why) => {
            return Port::Nothing(place, Why::Failed(why));
        }
    };
    let has_rsa = |found: &Use| found.algorithm == "RSA" && found.role == Role::Signature;
    let not_read = uses.iter().any(has_rsa).then(|| NotRead {
        what: Subject::RsaSize,
        reason: "an SSH server does not say it in its lists".to_owned(),
        next: format!("{} | ssh-keygen -lf -", scan(&place)),
        place: place.clone(),
    });
    Port::Seen(Box::new(Seen {
        origin: Origin::Server,
        program: None,
        holder: None,
        service: Service::Ssh,
        place,
        greeting: Some(greeting),
        cuts_browsers: Vec::new(),
        prefers_old: Vec::new(),
        uses,
        not_read: not_read.into_iter().collect(),
    }))
}

/// The command that asks for the RSA key. The host is a name or an address: `Target` checked it.
fn scan(place: &Place) -> String {
    let port = match place.port {
        SSH => String::new(),
        port => format!("-p {port} "),
    };
    format!("ssh-keyscan {port}-t rsa {}", place.host)
}

/// A server only offers: what a visitor gets depends on the list of the visitor.
fn ssh_uses(place: &Place, offer: &ssh::Offer) -> Vec<Use> {
    let protocol = ("SSH 2".to_owned(), Role::Protocol);
    let mut uses = vec![as_use(place, protocol, "SSH-2.0", Standing::Chosen)];
    type Reader = fn(&str) -> Option<names::Parts>;
    let lists: [(&[String], Reader, Role); 4] = [
        (
            &offer.key_exchanges,
            names::ssh_key_exchange,
            Role::KeyExchange,
        ),
        (&offer.host_keys, names::ssh_host_key, Role::Signature),
        (&offer.ciphers, names::ssh_cipher, Role::Encryption),
        (&offer.macs, names::ssh_mac, Role::Hash),
    ];
    for (list, read, role) in lists {
        for name in list.iter().filter(|name| !names::is_marker(name)) {
            // An unknown name stays as it is: the judge says that it does not know it.
            let parts = read(name).unwrap_or_else(|| vec![(name.clone(), role)]);
            uses.extend(
                parts
                    .into_iter()
                    .map(|part| as_use(place, part, name, Standing::Offered)),
            );
        }
    }
    uses
}

fn as_use(
    place: &Place,
    (algorithm, role): (String, Role),
    written: &str,
    standing: Standing,
) -> Use {
    Use {
        algorithm,
        written: written.to_owned(),
        role,
        place: place.clone(),
        standing,
        certificate: None,
    }
}

// --- TLS -----------------------------------------------------------------------------------------

/// What one address said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    /// Question 1.
    pub visit: tls::Answer,
    /// Question 1 was cut, and worked without post-quantum.
    pub cuts_browsers: bool,
    /// Questions 2 to 10.
    pub answers: BTreeMap<Question, tls::Answer>,
}

impl Told {
    fn hello(&self) -> Option<&Hello> {
        match &self.visit {
            tls::Answer::Hello(hello) => Some(hello),
            _ => None,
        }
    }

    /// Question 1 already answers some of the others.
    fn questions(&self) -> &'static [Question] {
        use Question as Q;
        const OLD: [Question; 6] = [
            Q::Tls12,
            Q::WeakSuites,
            Q::Tls11,
            Q::Tls10,
            Q::RsaExchange,
            Q::FiniteField,
        ];
        const ALL: [Question; 8] = [
            Q::PostQuantum,
            Q::OlderGroups,
            Q::Tls12,
            Q::WeakSuites,
            Q::Tls11,
            Q::Tls10,
            Q::RsaExchange,
            Q::FiniteField,
        ];
        match self.hello() {
            Some(Hello {
                version: 0x0304,
                group: Some(group),
                ..
            }) if names::POST_QUANTUM_GROUPS.contains(group) => &OLD,
            // With TLS 1.3 it would have used it: so it has no post-quantum. A visitor of today
            // does not offer all that question 4 does.
            Some(Hello {
                version: 0x0303, ..
            }) => &OLD,
            _ => &ALL,
        }
    }

    /// Question 10. A client of today was refused, and an older one got the old Diffie-Hellman, that
    /// browsers do not have. The server can still have something else for them, behind it.
    fn hides_browsers(&self) -> bool {
        is_no(&self.visit)
            && matches!(self.answers.get(&Question::Tls12), Some(tls::Answer::Hello(hello))
                if hello.version == 0x0303 && agreement(hello) == Agreement::FiniteField)
    }
}

fn agreement(hello: &Hello) -> Agreement {
    names::agreement(names::suite(hello.suite).unwrap_or_default())
}

fn one_of_each(addresses: &[SocketAddr]) -> impl Iterator<Item = SocketAddr> + '_ {
    let four = addresses.iter().find(|address| address.is_ipv4());
    let six = addresses.iter().find(|address| address.is_ipv6());
    four.into_iter().chain(six).copied()
}

fn ask_tls(
    host: &str,
    addresses: &[SocketAddr],
    network: &Network,
    end: Instant,
    at_once: usize,
) -> Port {
    let until = || end.min(Instant::now() + network.patience);
    let address = host.parse::<IpAddr>().ok();
    let sent_name = address.is_none().then_some(host);
    let name = match address {
        Some(address) => Ok(ServerName::from(address)),
        None => ServerName::try_from(host.to_owned()),
    };
    let doors: Vec<SocketAddr> = one_of_each(addresses).collect();
    let Ok(name) = name else {
        return Port::Nothing(place(host, doors[0]), Why::Name);
    };
    let visits = a_few_at_once(&doors, at_once, |door| {
        let visit = |is_modern| tls::visit(network, *door, &name, is_modern, until());
        let first = visit(true);
        if !matches!(first, CUT | tls::Answer::Failed(Failure::Silence)) {
            return (first, false);
        }
        let small = visit(false);
        if !matches!(small, tls::Answer::Hello(_)) {
            return (first, false);
        }
        // Any network cuts a connection one day: only the second time is a finding.
        match if first == CUT { visit(true) } else { first } {
            again @ tls::Answer::Hello(_) => (again, false),
            _ => (small, true),
        }
    });
    let mut told: Vec<(SocketAddr, Told)> = Vec::new();
    for (door, visit) in doors.iter().zip(visits) {
        let (visit, cuts_browsers) =
            visit.unwrap_or((tls::Answer::Other("a damaged answer".to_owned()), false));
        let answers = BTreeMap::new();
        told.push((
            *door,
            Told {
                visit,
                cuts_browsers,
                answers,
            },
        ));
    }
    // The first that answers a visitor, then the first that opens.
    let is_open = |told: &Told| !matches!(told.visit, tls::Answer::NotOpen(_));
    told.sort_by_key(|(_, told)| (told.hello().is_none(), !is_open(told)));
    if told.iter().any(|(_, told)| told.visit == tls::Answer::Ssh) {
        return ask_ssh(host, doors[0].port(), addresses, network, end);
    }

    // Both addresses are often the same server: the other questions then go to one of them.
    let same = |other: &Told| {
        let short = |told: &Told| {
            let hello = told.hello()?;
            let chain = certificate::chain(&hello.certificates, host, &network.roots);
            let place = place(host, doors[0]);
            let mut uses = hello_uses(&place, hello, Standing::Chosen, chain.as_ref());
            uses.extend(chain_uses(&place, chain?));
            let short = uses.into_iter().map(|found| (found.algorithm, found.role));
            Some((told.cuts_browsers, short.collect::<Vec<_>>()))
        };
        short(other) == short(&told[0].1)
    };
    let differs = told.len() == 2 && is_open(&told[1].1) && !same(&told[1].1);
    let asked = if differs { 2 } else { 1 };
    let jobs: Vec<(usize, Question)> = (0..asked)
        .filter(|at| is_open(&told[*at].1))
        .flat_map(|at| {
            told[at]
                .1
                .questions()
                .iter()
                .map(move |question| (at, *question))
        })
        .collect();
    let ask = |address: SocketAddr, question: Question| {
        let ask = || tls::ask(network, address, sent_name, question, until());
        match ask() {
            CUT => ask(),
            answer => answer,
        }
    };
    let answers = a_few_at_once(&jobs, at_once, |(at, question)| ask(told[*at].0, *question));
    for ((at, question), answer) in jobs.iter().zip(answers) {
        let answer = answer.unwrap_or(tls::Answer::Other("a damaged answer".to_owned()));
        told[*at].1.answers.insert(*question, answer);
    }
    for (address, told) in told.iter_mut().filter(|(_, told)| told.hides_browsers()) {
        let answer = ask(*address, Question::NoFiniteField);
        told.answers.insert(Question::NoFiniteField, answer);
    }

    for (address, told) in &mut told {
        for (question, unsigned) in [
            (Question::Tls11, Question::Tls11Unsigned),
            (Question::Tls10, Question::Tls10Unsigned),
        ] {
            if let Some(tls::Answer::Stopped(_)) = told.answers.get(&question) {
                told.answers.insert(question, ask(*address, unsigned));
            }
        }
    }

    let mut port = read_tls(place(host, told[0].0), &told[0].1, &network.roots);
    if let Port::Seen(seen) = &mut port
        && let Some((other, answers)) = told.get(1)
    {
        let other = place(host, *other);
        match read_tls(other.clone(), answers, &network.roots) {
            Port::Seen(found) if differs => {
                seen.cuts_browsers.extend(found.cuts_browsers);
                seen.prefers_old.extend(found.prefers_old);
                seen.uses.extend(found.uses);
                seen.not_read.extend(found.not_read);
            }
            // The same server, or an address where nothing listens: nothing more to say.
            Port::Seen(_) | Port::Nothing(_, Why::Failed(Failure::Closed)) => {}
            Port::Nothing(_, why) => {
                let is_ipv6 = other.address.is_some_and(|address| address.is_ipv6());
                let (what, next) = if is_ipv6 {
                    (Subject::Ipv6, "Run ciphound on a machine that has IPv6.")
                } else {
                    (Subject::Port, "Visitors without IPv6 cannot open it.")
                };
                seen.not_read.push(NotRead {
                    place: other,
                    what,
                    reason: why.words(),
                    next: next.to_owned(),
                });
            }
        }
    }
    port
}

/// What the answers of one address show, one answer after the other.
struct Reading<'a> {
    place: Place,
    roots: &'a [TrustAnchor<'a>],
    uses: Vec<Use>,
    not_read: Vec<NotRead>,
}

impl Reading<'_> {
    fn has_certificate(&self) -> bool {
        self.uses.iter().any(|found| found.certificate.is_some())
    }

    fn hello(&mut self, hello: &Hello, standing: Standing) {
        let chain = certificate::chain(&hello.certificates, &self.place.host, self.roots);
        for new in hello_uses(&self.place, hello, standing, chain.as_ref()) {
            let same = |old: &Use| {
                (&old.algorithm, &old.written, old.role) == (&new.algorithm, &new.written, new.role)
            };
            if !self.uses.iter().any(same) {
                self.uses.push(new);
            }
        }
        // The chain of a visitor counts. An old question only shows its own when nothing else did.
        let Some(chain) = chain.filter(|_| !self.has_certificate()) else {
            return;
        };
        if let Some(name) = &chain.missing {
            if chain.is_for_the_web {
                self.doubt(
                    Subject::Authority,
                    format!("the server did not send {name}"),
                );
            } else {
                let reason = format!("{name} is not public, and the server did not send it");
                self.doubt(Subject::PrivateAuthority, reason);
            }
        }
        self.uses.extend(chain_uses(&self.place, chain));
    }

    fn group(&mut self, group: u16) {
        let named = (group_name(group), Role::KeyExchange);
        let written = group_written(group);
        let same = |old: &Use| old.written == written && old.role == Role::KeyExchange;
        if !self.uses.iter().any(same) {
            let new = as_use(&self.place, named, &written, Standing::Offered);
            self.uses.push(new);
        }
    }

    fn doubt(&mut self, what: Subject, reason: String) {
        // Two questions can leave the same doubt.
        let is_same = |old: &NotRead| old.what == what && old.reason == reason;
        if self.not_read.iter().any(is_same) {
            return;
        }
        self.not_read.push(NotRead {
            place: self.place.clone(),
            what,
            reason,
            next: next(what).to_owned(),
        });
    }
}

/// An answer that says no, in a way that leaves no doubt.
fn is_no(answer: &tls::Answer) -> bool {
    matches!(answer, tls::Answer::Alert(40 | 47 | 70 | 71))
}

fn no_answer(answer: &tls::Answer) -> String {
    use tls::Answer as A;
    match answer {
        A::Failed(why) | A::NotOpen(why) => reason(*why).to_owned(),
        A::Alert(alert) => format!("the server refused with the alert {alert}"),
        A::Stopped(alert) => format!("the server began, then stopped with the alert {alert}"),
        A::Other(sent) => format!("the server sent {sent}"),
        _ => "the answer says nothing about it".to_owned(),
    }
}

/// What the answers of one address show.
fn read_tls(place: Place, told: &Told, roots: &[TrustAnchor<'_>]) -> Port {
    use Question as Q;
    use tls::Answer as A;
    let answers = &told.answers;
    let mut reading = Reading {
        place,
        roots,
        uses: Vec::new(),
        not_read: Vec::new(),
    };
    if let Some(hello) = told.hello() {
        reading.hello(hello, Standing::Chosen);
    }
    // When a client of today is refused, an older one gets something. What a browser can offer comes
    // before the rest.
    let first = match answers.get(&Q::NoFiniteField) {
        Some(A::Hello(_)) => Q::NoFiniteField,
        _ => Q::Tls12,
    };
    let old = [
        Q::NoFiniteField,
        Q::Tls12,
        Q::WeakSuites,
        Q::Tls11,
        Q::Tls10,
        Q::RsaExchange,
        Q::FiniteField,
    ];
    for question in old {
        if let Some(A::Hello(hello)) = answers.get(&question) {
            reading.hello(
                hello,
                if question == first && told.hello().is_none() {
                    Standing::Chosen
                } else {
                    Standing::Offered
                },
            );
        }
    }
    for question in [Q::PostQuantum, Q::OlderGroups] {
        if let Some(A::Group(group)) = answers.get(&question) {
            reading.group(*group);
        }
    }
    if reading.uses.is_empty() {
        let first = [Some(&told.visit), answers.get(&Q::Tls12)];
        let why = first.into_iter().flatten().find_map(|answer| match answer {
            A::Alert(alert) | A::Stopped(alert) => Some(Why::Refused(*alert)),
            A::Other(said) => Some(Why::Sent(said.clone())),
            A::Failed(why) | A::NotOpen(why) => Some(Why::Failed(*why)),
            _ => None,
        });
        return Port::Nothing(reading.place, why.unwrap_or(Why::Failed(Failure::Cut)));
    }

    if told.hello().is_none() && !is_no(&told.visit) {
        reading.doubt(Subject::Visit, no_answer(&told.visit));
    }
    if let Some(answer) = answers.get(&Q::NoFiniteField)
        && !matches!(answer, A::Hello(_))
        && !is_no(answer)
    {
        reading.doubt(Subject::Visit, no_answer(answer));
    }
    if let Some(answer) = answers.get(&Q::PostQuantum) {
        // "No" counts when the same question works with the older groups, or without TLS 1.3. And
        // a server that refuses all that a browser offers refuses this too.
        let control = answers.get(&Q::OlderGroups);
        let is_control = matches!(control, Some(A::Group(_)))
            || matches!((control, answers.get(&Q::Tls12)), (Some(no), Some(A::Hello(_))) if is_no(no));
        let is_known = matches!(answer, A::Group(_) | A::Alert(70))
            || is_no(answer) && is_control
            || is_no(&told.visit);
        if !is_known {
            reading.doubt(Subject::PostQuantum, no_answer(answer));
        }
    }
    for (question, what) in [
        (Q::Tls12, Subject::Tls12),
        (Q::WeakSuites, Subject::WeakCiphers),
        (Q::RsaExchange, Subject::OldExchanges),
        (Q::FiniteField, Subject::OldExchanges),
        (Q::Tls11, Subject::Tls11),
        (Q::Tls10, Subject::Tls10),
    ] {
        if let Some(answer) = answers.get(&question)
            && !matches!(answer, A::Hello(_))
            && !is_no(answer)
        {
            reading.doubt(what, no_answer(answer));
        }
    }
    if !reading.has_certificate() {
        let reason = "it was not sent, or not readable".to_owned();
        reading.doubt(Subject::Certificate, reason);
    }
    // Question 1 does not offer the old key exchanges, and question 4 does, after ECDHE. A browser can
    // offer RSA, and not the old Diffie-Hellman: this answer then hides what a browser gets.
    let is_tls13 = told.hello().is_some_and(|hello| hello.version == 0x0304);
    let prefers_curve = matches!(answers.get(&Q::Tls12), Some(A::Hello(hello))
        if agreement(hello) == Agreement::Curve);
    let here = |is_it: bool| is_it.then_some(reading.place.address);
    Port::Seen(Box::new(Seen {
        origin: Origin::Server,
        program: None,
        holder: None,
        service: Service::Tls,
        greeting: None,
        cuts_browsers: here(told.cuts_browsers).into_iter().collect(),
        prefers_old: here(!is_tls13 && !prefers_curve).into_iter().collect(),
        place: reading.place,
        uses: reading.uses,
        not_read: reading.not_read,
    }))
}

/// What to do about a doubt.
fn next(what: Subject) -> &'static str {
    match what {
        Subject::Visit => "Run it again, and try the site in a browser.",
        Subject::PostQuantum => "Look for the list of groups in the settings of the server.",
        Subject::WeakCiphers | Subject::OldExchanges => {
            "Look for the list of ciphers in the settings of the server."
        }
        Subject::Tls12 | Subject::Tls11 | Subject::Tls10 => {
            "Look for the lowest version of TLS in the settings of the server."
        }
        Subject::Authority => {
            "Add it to the settings of the server: some visitors cannot open the site without it."
        }
        Subject::PrivateAuthority => {
            "If it is yours, look at its own certificate: openssl x509 -noout -text -in FILE"
        }
        Subject::Certificate | Subject::RsaSize | Subject::Ipv6 | Subject::Port => {
            "Run it again, from another place too."
        }
        Subject::Tool | Subject::Others | Subject::File | Subject::Named | Subject::Entry => {
            "Run it again."
        }
    }
}

fn group_name(number: u16) -> String {
    match names::group(number) {
        Some((name, _)) => name.to_owned(),
        None => format!("group {number}"),
    }
}

fn group_written(number: u16) -> String {
    match names::group(number) {
        Some((_, written)) => written.to_owned(),
        None => format!("0x{number:04x}"),
    }
}

/// What a server chose, one use for each part.
fn hello_uses(place: &Place, hello: &Hello, standing: Standing, chain: Option<&Chain>) -> Vec<Use> {
    let suite = names::suite(hello.suite).unwrap_or("unknown");
    let version = names::version(hello.version).unwrap_or("unknown");
    let protocol = (version.to_owned(), Role::Protocol);
    let mut uses = vec![as_use(place, protocol, version, standing)];

    let agreement = names::agreement(suite);
    let key_exchange = match (agreement, hello.group, hello.prime_bits) {
        (Agreement::Rsa, ..) => match chain {
            // The key of the certificate encrypts the key of the session.
            Some(chain) => chain.site.key.algorithm.clone(),
            None => "RSA".to_owned(),
        },
        (Agreement::Static, ..) if suite.starts_with("TLS_ECDH_") => "static ECDH".to_owned(),
        (Agreement::Static, ..) => "static DH".to_owned(),
        (_, Some(group), _) => group_name(group),
        (Agreement::FiniteField, _, Some(bits)) => format!("DH-{bits}"),
        (Agreement::FiniteField, ..) => "DH".to_owned(),
        _ => "an unknown group".to_owned(),
    };
    let written = match (agreement, hello.group) {
        (Agreement::Apart, Some(group)) => group_written(group),
        _ => suite.to_owned(),
    };
    let key_exchange = (key_exchange, Role::KeyExchange);
    uses.push(as_use(place, key_exchange, &written, standing));
    let parts = names::suite_parts(suite).into_iter();
    uses.extend(parts.map(|part| as_use(place, part, suite, standing)));
    uses
}

/// The keys and the signatures of its certificates.
fn chain_uses(place: &Place, chain: Chain) -> Vec<Use> {
    let mut uses = Vec::new();
    let mut add = |named: Named, role, certificate: &Certificate| {
        let part = (named.algorithm, role);
        uses.push(Use {
            certificate: Some(certificate.clone()),
            ..as_use(place, part, &named.written, Standing::Chosen)
        });
    };
    let mut add_link = |link: Link, role| {
        add(link.key, role, &link.certificate);
        if let Some(signed) = link.signed {
            add(signed, Role::Signature, &link.certificate);
        }
    };
    add_link(chain.site, Role::Signature);
    for authority in chain.authorities {
        add_link(authority, Role::Authority);
    }
    uses
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_is_a_name_an_address_or_a_page() {
        for (word, host, port) in [
            ("example.com", "example.com", None),
            ("Example.COM.", "example.com", None),
            ("example.com:8443", "example.com", Some(8443)),
            ("https://example.com/a:b?c#d", "example.com", None),
            ("https://example.com:8443/", "example.com", Some(8443)),
            ("127.0.0.1:22", "127.0.0.1", Some(22)),
            ("::1", "::1", None),
            ("[::1]", "::1", None),
            ("[2001:db8::1]:22", "2001:db8::1", Some(22)),
        ] {
            let target = Target::parse(word).expect(word);
            assert_eq!((target.host.as_str(), target.port), (host, port), "{word}");
            assert_eq!(Target::parse(&target.to_string()), Ok(target), "{word}");
        }
    }

    #[test]
    fn what_is_not_a_server_is_refused() {
        for (word, message) in [
            ("example.com:0", "is not a port"),
            ("example.com:65536", "is not a port"),
            ("example.com:https", "is not a port"),
            ("example.com:", "is not a port"),
            ("$(id)", "is not the name"),
            ("-oProxyCommand=x", "is not the name"),
            ("a b", "is not the name"),
            ("", "is not the name"),
            ("bücher.example", "is not the name"),
            ("git@example.com", "is not the name"),
        ] {
            let error = Target::parse(word).expect_err(word);
            assert!(error.message.contains(message), "{word}: {}", error.message);
            assert!(!error.hint.is_empty(), "{word}");
        }
    }
}
