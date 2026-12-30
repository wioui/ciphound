//! The future, tried today: what still works without an algorithm, and what stops.

use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use jiff::civil::Date;
use serde_json::{Value, json};

use crate::errors::Result;
use crate::look::{names, server, tls};
use crate::model::{Found, Origin, Role, Seen, Service, Standing, Subject, Use};
use crate::net::{Failure, Network};
use crate::report::terminal::Screen;
use crate::report::words;
use crate::rules::Rules;
use crate::{VERSION, clean};

const STOPS: &str = "stops";
const CANT_TELL: &str = "can't tell";
const WORKS: &str = "still works";

/// The column of the state on the screen.
const STATE: usize = 14;

/// What one place does without the algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub place: String,
    /// "still works", "stops" or "can't tell".
    pub state: &'static str,
    /// What it still works with.
    pub with: Option<String>,
    /// "with X25519MLKEM768", why it stops, or why nobody can tell.
    pub why: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
    /// The name of the algorithm in the rules: "P-256".
    pub algorithm: String,
    /// What was asked. Empty for this machine.
    pub target: String,
    pub title: String,
    /// The day of the rules.
    pub rules: Date,
    pub lines: Vec<Line>,
}

impl Outcome {
    /// The worst of the lines.
    fn state(&self) -> &'static str {
        let states = self.lines.iter().map(|line| line.state);
        states.max_by_key(|state| rank(state)).unwrap_or(CANT_TELL)
    }
}

/// `place` is a server, a folder, a CBOM, or nothing for this machine.
pub fn look(
    algorithm: &str,
    place: Option<&str>,
    rules: &Rules,
    network: &Network,
    _today: Date,
) -> Result<Outcome> {
    let found = crate::look::look(place, network)?;
    let asked = Asked {
        name: algorithm,
        rules,
        network: Some(network),
    };
    let lines = lines(&asked, &found, |seen, without| {
        ask_exchange(seen, without, network)
    });
    Ok(Outcome {
        algorithm: algorithm.to_owned(),
        target: place.unwrap_or_default().to_owned(),
        title: found.title,
        rules: rules.read,
        lines,
    })
}

// --- the algorithm -------------------------------------------------------------------------------

/// Does a name fall with the algorithm? "Maybe" is a name without a size, when a size was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Hit {
    No,
    Maybe,
    Yes,
}

struct Asked<'a> {
    name: &'a str,
    rules: &'a Rules,
    /// To ask a server again. None when nothing may be asked.
    network: Option<&'a Network>,
}

/// The curves, and the names that say no curve.
const CURVES: [&str; 9] = [
    "P-256",
    "P-384",
    "P-521",
    "secp256k1",
    "brainpoolP256r1",
    "brainpoolP384r1",
    "brainpoolP512r1",
    "X25519",
    "X448",
];

/// Is `name` one of the algorithms that `family` names? ECDSA is a signature with any of these curves,
/// and ECDH a key exchange with one.
fn is_of_family(family: &str, name: &str, role: Role) -> bool {
    let is_curve = CURVES.contains(&name);
    let is_exchange = role == Role::KeyExchange;
    match family {
        "ECDSA" => (is_curve || name == "EC") && !is_exchange,
        "ECDH" => (is_curve || ["EC", "static ECDH"].contains(&name)) && is_exchange,
        "EC" => is_curve || ["ECDSA", "ECDH", "static ECDH", "Ed25519", "Ed448"].contains(&name),
        "DH" => name == "static DH",
        "AES" => name.starts_with("AES-"),
        _ => false,
    }
}

impl Asked<'_> {
    fn hit(&self, found: &str, role: Role) -> Hit {
        if found == self.name || is_of_family(self.name, found, role) {
            return Hit::Yes;
        }
        // "ECDSA" in a file can be P-256: nothing there says so.
        if is_of_family(found, self.name, role) {
            return Hit::Maybe;
        }
        match (self.rules.algorithm(self.name), self.rules.algorithm(found)) {
            (Some((asked, None)), Some((known, Some(_)))) if asked.name == known.name => Hit::Yes,
            (Some((asked, Some(_))), Some((known, None))) if asked.name == known.name => Hit::Maybe,
            _ => Hit::No,
        }
    }

    /// The TLS groups that go away with it.
    fn groups(&self) -> Vec<u16> {
        all_groups()
            .filter(|number| {
                names::group(*number)
                    .is_some_and(|(name, _)| self.hit(name, Role::KeyExchange) == Hit::Yes)
            })
            .collect()
    }

    /// The signatures of TLS that need a key of this algorithm.
    fn signatures(&self) -> Vec<u16> {
        match self.name {
            "P-256" => vec![0x0403],
            "P-384" => vec![0x0503],
            "P-521" => vec![0x0603],
            "ECDSA" => vec![0x0403, 0x0503, 0x0603],
            "EC" => vec![0x0403, 0x0503, 0x0603, 0x0807, 0x0808],
            "Ed25519" => vec![0x0807],
            "Ed448" => vec![0x0808],
            name if name == "RSA" || name.starts_with("RSA-") => {
                vec![0x0401, 0x0501, 0x0601, 0x0804, 0x0805, 0x0806]
            }
            _ => Vec::new(),
        }
    }

    /// Can a certificate hold it, as a key or as the hash of its signature?
    fn can_be_in_certificate(&self) -> bool {
        const STARTS: [&str; 11] = [
            "RSA",
            "EC",
            "P-",
            "Ed",
            "DSA",
            "ML-DSA",
            "SLH-DSA",
            "SHA-",
            "MD",
            "brainpool",
            "secp256k1",
        ];
        STARTS.iter().any(|start| self.name.starts_with(start))
    }
}

fn all_groups() -> impl Iterator<Item = u16> {
    let groups = names::POST_QUANTUM_GROUPS.iter();
    groups.chain(&names::OLDER_GROUPS).copied()
}

/// One name of a list, with all its parts: "ssh-rsa" falls without RSA and without SHA-1.
struct Name<'a> {
    written: &'a str,
    algorithm: &'a str,
    standing: Standing,
    hit: Hit,
}

fn names_of<'a>(asked: &Asked<'_>, uses: impl Iterator<Item = &'a Use>) -> Vec<Name<'a>> {
    let mut found: Vec<Name<'a>> = Vec::new();
    for new in uses {
        let hit = asked.hit(&new.algorithm, new.role);
        match found.iter_mut().find(|name| name.written == new.written) {
            Some(name) => {
                name.hit = name.hit.max(hit);
                if new.standing == Standing::Chosen {
                    name.standing = Standing::Chosen;
                }
            }
            None => found.push(Name {
                written: &new.written,
                algorithm: &new.algorithm,
                standing: new.standing,
                hit,
            }),
        }
    }
    found
}

// --- one answer ----------------------------------------------------------------------------------

/// What one question says about a place.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Part {
    state: &'static str,
    with: Option<String>,
    why: String,
}

fn works_with(name: &str) -> Part {
    Part {
        state: WORKS,
        with: Some(clean::text(name, 60)),
        why: String::new(),
    }
}

fn stops(why: String) -> Part {
    Part {
        state: STOPS,
        with: None,
        why,
    }
}

fn cant_tell(why: impl Into<String>) -> Part {
    Part {
        state: CANT_TELL,
        with: None,
        why: why.into(),
    }
}

fn rank(state: &str) -> u8 {
    match state {
        STOPS => 2,
        CANT_TELL => 1,
        _ => 0,
    }
}

/// The worst of the parts. No part: the algorithm is not there.
fn line(place: String, parts: Vec<Part>) -> Line {
    let state = parts.iter().map(|part| part.state);
    let state = state.max_by_key(|state| rank(state)).unwrap_or(WORKS);
    let mut with: Vec<String> = Vec::new();
    let mut why: Vec<String> = Vec::new();
    for part in parts.into_iter().filter(|part| part.state == state) {
        if let Some(name) = part.with
            && !with.contains(&name)
        {
            with.push(name);
        }
        if !part.why.is_empty() && !why.contains(&part.why) {
            why.push(part.why);
        }
    }
    let with = (!with.is_empty()).then(|| words::listed(&with));
    let why = match &with {
        Some(with) => format!("with {with}"),
        None if why.is_empty() => "it does not use it".to_owned(),
        None => why.join(". "),
    };
    Line {
        place,
        state,
        with,
        why,
    }
}

// --- the places ----------------------------------------------------------------------------------

/// `exchange` asks a TLS server what it does without some groups.
fn lines(asked: &Asked<'_>, found: &Found, exchange: impl Fn(&Seen, &[u16]) -> Part) -> Vec<Line> {
    let mut lines = Vec::new();
    let mut written: Vec<&Use> = Vec::new();
    let mut has_files = false;
    let mut unread = 0;
    for seen in &found.seen {
        let place = clean::text(&seen.place.to_string(), 200);
        match (seen.origin, seen.service) {
            (Origin::Server, Service::Tls) => {
                lines.push(line(place, tls_parts(asked, seen, &exchange)));
            }
            (Origin::Server, Service::Ssh) => lines.push(line(place, ssh_parts(asked, seen))),
            (Origin::Server, Service::Other) | (Origin::Tool, _) => {
                lines.push(line(place, tool_parts(asked, seen)));
            }
            (Origin::File | Origin::Bom, _) => {
                has_files = true;
                written.extend(&seen.uses);
            }
        }
        // What was not read could name it too.
        for doubt in &seen.not_read {
            match doubt.what {
                Subject::File | Subject::Entry => unread += 1,
                Subject::Port | Subject::Tool | Subject::Others => {
                    let place = clean::text(&doubt.place.to_string(), 200);
                    let why = clean::text(&doubt.reason, 200);
                    lines.push(line(place, vec![cant_tell(why)]));
                }
                _ => {}
            }
        }
    }
    let title = clean::text(&found.title, 200);
    let named = file_lines(asked, &written);
    if has_files && named.is_empty() && unread == 0 {
        let none = Part {
            state: WORKS,
            with: None,
            why: "no line names it".to_owned(),
        };
        lines.push(line(title.clone(), vec![none]));
    }
    lines.extend(named);
    if unread > 0 {
        let why = match unread {
            1 => "1 file or entry was not read".to_owned(),
            count => format!("{count} files or entries were not read"),
        };
        lines.push(line(title.clone(), vec![cant_tell(why)]));
    }
    if lines.is_empty() {
        let why = "ciphound found no cryptography there";
        lines.push(line(title, vec![cant_tell(why)]));
    }
    lines.sort_by_key(|line| std::cmp::Reverse(rank(line.state)));
    lines
}

/// The lines of files and the entries of a CBOM that name it.
fn file_lines(asked: &Asked<'_>, uses: &[&Use]) -> Vec<Line> {
    let mut groups: Vec<(String, Role, Vec<&Use>)> = Vec::new();
    for found in uses {
        let place = clean::text(&found.place.to_string(), 200);
        let same = groups
            .iter_mut()
            .find(|(known, role, _)| *known == place && *role == found.role);
        match same {
            Some((_, _, group)) => group.push(found),
            None => groups.push((place, found.role, vec![found])),
        }
    }
    let mut places: Vec<(String, Vec<Part>)> = Vec::new();
    for (place, _, group) in groups {
        let names = names_of(asked, group.into_iter());
        if names.iter().all(|name| name.hit == Hit::No) {
            continue;
        }
        let others: Vec<String> = names
            .iter()
            .filter(|name| name.hit == Hit::No)
            .map(|name| clean::text(name.algorithm, 60))
            .collect();
        let part = if !others.is_empty() {
            works_with(&words::a_few(&others, 4))
        } else if names.iter().any(|name| name.hit == Hit::Maybe) {
            cant_tell(match asked.name.starts_with(['R', 'D', 'A']) {
                true => "the size is not written there",
                false => "the curve is not written there",
            })
        } else {
            stops("it names nothing else".to_owned())
        };
        match places.iter_mut().find(|(known, _)| *known == place) {
            Some((_, parts)) => parts.push(part),
            None => places.push((place, vec![part])),
        }
    }
    let places = places.into_iter();
    places.map(|(place, parts)| line(place, parts)).collect()
}

/// A tool only offers what is in its lists.
fn tool_parts(asked: &Asked<'_>, seen: &Seen) -> Vec<Part> {
    let mut parts = Vec::new();
    for role in Role::ALL {
        let names = names_of(asked, seen.uses.iter().filter(|found| found.role == role));
        if names.iter().all(|name| name.hit == Hit::No) {
            continue;
        }
        let left = names.iter().find(|name| name.hit == Hit::No);
        parts.push(match left {
            Some(name) if seen.service == Service::Ssh => works_with(name.written),
            Some(name) => works_with(name.algorithm),
            None if names.iter().any(|name| name.hit == Hit::Maybe) => {
                cant_tell("its list does not say the size")
            }
            None => stops(only(&names)),
        });
    }
    parts
}

fn only(names: &[Name<'_>]) -> String {
    let names: Vec<String> = names
        .iter()
        .map(|name| clean::text(name.written, 60))
        .collect();
    format!("it only has {}", words::a_few(&names, 5))
}

/// What the `ssh` of today and the server still have in common.
fn ssh_parts(asked: &Asked<'_>, seen: &Seen) -> Vec<Part> {
    let client = &asked.rules.client;
    let lists = [
        (Role::KeyExchange, &client.key_exchanges),
        (Role::Signature, &client.host_keys),
        (Role::Encryption, &client.ciphers),
        (Role::Hash, &client.macs),
    ];
    let mut parts = Vec::new();
    for (role, client) in lists {
        let names = names_of(asked, seen.uses.iter().filter(|found| found.role == role));
        if names.iter().all(|name| name.hit == Hit::No) {
            continue;
        }
        let common: Vec<&Name<'_>> = client
            .iter()
            .filter_map(|wanted| names.iter().find(|name| name.written == wanted))
            .collect();
        let left = common.iter().find(|name| name.hit == Hit::No);
        parts.push(match left {
            Some(name) => works_with(name.written),
            None if common.iter().any(|name| name.hit == Hit::Maybe) => {
                cant_tell("its lists do not say the size")
            }
            None if !common.is_empty() || names.iter().all(|name| name.hit == Hit::Yes) => {
                stops(only(&names))
            }
            None => cant_tell("the ssh of today takes none of its other names"),
        });
    }
    let is_there = |found: &Use| asked.hit(&found.algorithm, found.role) != Hit::No;
    if parts.is_empty() && seen.uses.iter().any(is_there) {
        parts.push(cant_tell("ciphound cannot try this one on SSH"));
    }
    parts
}

fn tls_parts(
    asked: &Asked<'_>,
    seen: &Seen,
    exchange: impl Fn(&Seen, &[u16]) -> Part,
) -> Vec<Part> {
    let mut parts = Vec::new();
    let groups = asked.groups();
    if !groups.is_empty() {
        parts.push(exchange(seen, &groups));
    }
    parts.extend(chain_part(asked, seen));
    // The question about groups already answered for the key exchange.
    let roles = Role::ALL.into_iter();
    for role in roles.filter(|role| groups.is_empty() || *role != Role::KeyExchange) {
        let of_role = |found: &&Use| found.role == role && found.certificate.is_none();
        let names = names_of(asked, seen.uses.iter().filter(of_role));
        if names.iter().all(|name| name.hit == Hit::No) {
            continue;
        }
        let chosen = |name: &&Name<'_>| name.standing == Standing::Chosen;
        let is_hit = names.iter().filter(chosen).any(|name| name.hit != Hit::No);
        // What a browser refuses is no way out.
        let is_usable = |name: &&Name<'_>| {
            name.hit == Hit::No
                && !["TLS 1.0", "TLS 1.1", "SSL 3.0"].contains(&name.algorithm)
                && !names::WEAK_SUITES
                    .iter()
                    .any(|(_, suite)| *suite == name.written)
        };
        let other = names
            .iter()
            .filter(is_usable)
            .max_by_key(|name| name.standing == Standing::Chosen);
        parts.push(match other {
            Some(name) => works_with(name.algorithm),
            None if is_hit => cant_tell(format!(
                "a visitor gets it, and ciphound saw no other {}",
                role.word()
            )),
            None => cant_tell(format!("ciphound saw no other {}", role.word())),
        });
    }
    parts
}

/// The keys and the signatures of the certificates.
fn chain_part(asked: &Asked<'_>, seen: &Seen) -> Option<Part> {
    let chain = || seen.uses.iter().filter(|found| found.certificate.is_some());
    let found = chain().find(|found| asked.hit(&found.algorithm, found.role) == Hit::Yes);
    if let Some(found) = found {
        let certificate = found.certificate.as_ref()?;
        let is_authority = chain().any(|other| {
            other.role == Role::Authority && other.certificate.as_ref() == Some(certificate)
        });
        let whose = match is_authority {
            true => format!("its authority {}", clean::text(&certificate.name, 60)),
            false => "its certificate".to_owned(),
        };
        let name = clean::text(&found.algorithm, 60);
        let is_hash = name.starts_with("SHA-") || name.starts_with("MD");
        // A server can hold two certificates: it shows the other one to who cannot read this one.
        let signatures = asked.signatures();
        if !is_authority && !is_hash && !signatures.is_empty() && seen.origin == Origin::Server {
            match asked
                .network
                .map(|network| ask_other(seen, &signatures, network))
            {
                Some(Some(true)) => return Some(works_with("another certificate")),
                // Asked for real: the alert is its answer to a visitor without these signatures.
                Some(Some(false)) => {
                    return Some(stops(format!(
                        "its certificate has a {name} key, and it refuses a visitor who \
                         cannot read it"
                    )));
                }
                Some(None) => {
                    return Some(cant_tell(format!(
                        "its certificate has a {name} key, and it did not say if it has another"
                    )));
                }
                None => {}
            }
        }
        return Some(stops(if is_hash {
            format!("{whose} is signed with {name}")
        } else {
            format!("{whose} has {} {name} key", words::a_or_an(&name))
        }));
    }
    if !asked.can_be_in_certificate() {
        return None;
    }
    if chain().any(|found| asked.hit(&found.algorithm, found.role) == Hit::Maybe) {
        return Some(cant_tell("the size of a key in its chain is not known"));
    }
    let is_missing = seen.not_read.iter().any(|doubt| {
        matches!(
            doubt.what,
            Subject::Certificate | Subject::Authority | Subject::PrivateAuthority
        )
    });
    (is_missing || chain().next().is_none())
        .then(|| cant_tell("its chain of certificates was not all read"))
}

// --- the question --------------------------------------------------------------------------------

/// Ask every address that was seen, first with all the groups, then without these.
fn ask_exchange(seen: &Seen, without: &[u16], network: &Network) -> Part {
    let host = seen.place.host.as_str();
    let name = host.parse::<IpAddr>().is_err().then_some(host);
    let mut addresses: Vec<IpAddr> = Vec::new();
    let of_uses = seen.uses.iter().map(|found| found.place.address);
    for address in std::iter::once(seen.place.address).chain(of_uses).flatten() {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    let all: Vec<u16> = all_groups().collect();
    let rest: Vec<u16> = all_groups()
        .filter(|group| !without.contains(group))
        .collect();
    let mut worst: Option<Part> = None;
    for address in addresses {
        let address = SocketAddr::new(address, seen.place.port);
        let ask = |groups: &[u16]| {
            let once = || {
                let until = Instant::now() + network.patience;
                tls::ask_groups(network, address, name, groups, until)
            };
            // Any network cuts a connection one day.
            match once() {
                tls::Answer::Failed(Failure::Cut) => once(),
                answer => answer,
            }
        };
        let control = ask(&all);
        let answer = matches!(control, tls::Answer::Group(_)).then(|| ask(&rest));
        let part = read_exchange(&control, answer.as_ref(), without, seen);
        if worst
            .as_ref()
            .is_none_or(|old| rank(part.state) > rank(old.state))
        {
            worst = Some(part);
        }
    }
    worst.unwrap_or_else(|| cant_tell("ciphound does not know its address"))
}

/// Does the server answer a visitor who cannot read these signatures? None when it does not say.
fn ask_other(seen: &Seen, without: &[u16], network: &Network) -> Option<bool> {
    let host = seen.place.host.as_str();
    let name = host.parse::<IpAddr>().is_err().then_some(host);
    let of_uses = seen.uses.iter().map(|found| found.place.address);
    let address = std::iter::once(seen.place.address)
        .chain(of_uses)
        .flatten()
        .next()?;
    let address = SocketAddr::new(address, seen.place.port);
    let ask = |without: &[u16]| {
        let until = Instant::now() + network.patience;
        tls::ask_signatures(network, address, name, without, until)
    };
    // The same question with every signature says if the server answers it at all.
    if ask(&[]) != tls::Flight::Sent {
        return None;
    }
    match ask(without) {
        tls::Flight::Sent => Some(true),
        tls::Flight::Refused => Some(false),
        tls::Flight::Unclear => None,
    }
}

/// `answer` is only asked when the control got a group.
fn read_exchange(
    control: &tls::Answer,
    answer: Option<&tls::Answer>,
    without: &[u16],
    seen: &Seen,
) -> Part {
    use tls::Answer as A;
    let why = |answer: &A| match answer {
        A::Failed(failure) | A::NotOpen(failure) => server::reason(*failure).to_owned(),
        A::Alert(alert) | A::Stopped(alert) => {
            format!("the server refused with the alert {alert}")
        }
        A::Other(said) => format!("the server sent {}", clean::text(said, 80)),
        _ => "the answer says nothing about it".to_owned(),
    };
    let Some(answer) = answer else {
        let has_tls13 = seen.uses.iter().any(|found| found.algorithm == "TLS 1.3");
        return match has_tls13 {
            true => cant_tell(why(control)),
            false => cant_tell("it has no TLS 1.3, and ciphound can only ask there"),
        };
    };
    match answer {
        A::Group(group) if !without.contains(group) => {
            let is_large = names::POST_QUANTUM_GROUPS.contains(group);
            match names::group(*group) {
                Some(_) if is_large && !seen.cuts_browsers.is_empty() => {
                    cant_tell("it cuts the larger message that its next group needs")
                }
                Some((name, _)) => works_with(name),
                None => cant_tell("it names a group that nobody offered"),
            }
        }
        // It was fine with all the groups: these were the only ones it had.
        A::Alert(40 | 47) => stops("it has no other group to agree on a key".to_owned()),
        other => cant_tell(why(other)),
    }
}

// --- the screen ----------------------------------------------------------------------------------

fn paint(screen: Screen, text: &str, style: &str) -> String {
    match screen.color && !text.is_empty() {
        true => format!("\x1b[{style}m{text}\x1b[0m"),
        false => text.to_owned(),
    }
}

fn style(state: &str) -> &'static str {
    match state {
        STOPS => "1;31",
        CANT_TELL => "1",
        _ => "32",
    }
}

fn len(text: &str) -> usize {
    text.chars().count()
}

/// Break between words, and inside a word only when it is longer than a line.
fn wrap(text: &str, room: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for word in text.split(' ') {
        match lines.last_mut() {
            Some(line) if len(line) + 1 + len(word) <= room => {
                line.push(' ');
                line.push_str(word);
            }
            _ => {
                let letters: Vec<char> = word.chars().collect();
                let parts = letters.chunks(room.max(1));
                lines.extend(parts.map(|part| part.iter().collect::<String>()));
            }
        }
    }
    lines
}

pub fn to_terminal(outcome: &Outcome, screen: Screen) -> String {
    let right = screen.width.clamp(60, 80) - 2;
    let algorithm = clean::text(&outcome.algorithm, 40);
    let state = outcome.state();
    let title = format!(
        "{} without {algorithm}",
        clean::text(&outcome.title, right - len(&algorithm) - 24)
    );
    let gap = right.saturating_sub(2 + len(&title) + len(state)).max(2);
    let mut text = format!(
        "\n  {}{}{}\n\n",
        paint(screen, &title, "1"),
        " ".repeat(gap),
        paint(screen, state, style(state))
    );

    let column = 2 + STATE;
    // The third column, when the names of the places leave room for it.
    let longest = outcome.lines.iter().map(|line| len(&line.place)).max();
    let third = Some(column + longest.unwrap_or(0) + 2).filter(|third| *third <= right - 30);
    for found in &outcome.lines {
        let start = format!(
            "  {}{}",
            paint(screen, found.state, style(found.state)),
            " ".repeat(STATE.saturating_sub(len(found.state)))
        );
        let under = third.unwrap_or(column);
        let why = wrap(&found.why, right - under);
        let mut why = why.iter();
        match third {
            Some(third) => {
                let gap = third - column - len(&found.place);
                let first = why.next().map_or("", String::as_str);
                text += &format!("{start}{}{}{first}\n", found.place, " ".repeat(gap));
            }
            None => {
                let mut start = start;
                for part in wrap(&found.place, right - column) {
                    text += &format!("{start}{part}\n");
                    start = " ".repeat(column);
                }
            }
        }
        for more in why {
            text += &format!("{}{more}\n", " ".repeat(under));
        }
    }
    let day = format!("Rules of {}", words::day(outcome.rules));
    text += &format!("\n  {}\n", paint(screen, &day, "2"));
    if screen.ascii_only {
        text = text.replace('…', "...");
        text = text
            .chars()
            .map(|c| if c.is_ascii() { c } else { '?' })
            .collect();
    }
    text
}

pub fn to_json(outcome: &Outcome) -> Value {
    let key = |state: &str| match state {
        STOPS => "stops",
        CANT_TELL => "cant_tell",
        _ => "still_works",
    };
    let places: Vec<Value> = outcome
        .lines
        .iter()
        .map(|line| {
            json!({
                "where": line.place,
                "state": key(line.state),
                "with": line.with,
                "why": line.why,
            })
        })
        .collect();
    json!({
        "ciphound": VERSION,
        "schema": 1,
        "without": outcome.algorithm,
        "target": outcome.target,
        "rules": outcome.rules.to_string(),
        "state": key(outcome.state()),
        "places": places,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Place;

    fn ssh(key_exchanges: &[&str]) -> Found {
        let place = Place {
            host: "git.example".to_owned(),
            port: 22,
            ..Place::default()
        };
        let uses = key_exchanges
            .iter()
            .flat_map(|written| {
                let parts = names::ssh_key_exchange(written).expect(written);
                parts.into_iter().map(|(algorithm, role)| Use {
                    algorithm,
                    written: (*written).to_owned(),
                    role,
                    place: place.clone(),
                    standing: Standing::Offered,
                    certificate: None,
                })
            })
            .collect();
        let seen = Seen {
            origin: Origin::Server,
            program: None,
            holder: None,
            service: Service::Ssh,
            place,
            greeting: None,
            cuts_browsers: Vec::new(),
            prefers_old: Vec::new(),
            uses,
            not_read: Vec::new(),
        };
        Found {
            seen: vec![seen],
            ..Found::default()
        }
    }

    fn without(name: &str, found: &Found) -> Line {
        let rules = Rules::load().expect("rules");
        let asked = Asked {
            name,
            rules: &rules,
            network: None,
        };
        let none = |_: &Seen, _: &[u16]| cant_tell("no network");
        lines(&asked, found, none).remove(0)
    }

    #[test]
    fn ssh_lists_without_diffie_hellman() {
        let azure = ssh(&[
            "diffie-hellman-group14-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group18-sha512",
        ]);
        let line = without("DH", &azure);
        assert_eq!(line.state, STOPS);
        assert!(line.why.contains("diffie-hellman-group14-sha256"));

        let github = ssh(&[
            "mlkem768x25519-sha256",
            "curve25519-sha256",
            "diffie-hellman-group-exchange-sha256",
        ]);
        let line = without("DH", &github);
        assert_eq!(line.state, WORKS);
        assert_eq!(line.with.as_deref(), Some("mlkem768x25519-sha256"));

        // The SHA-1 half of a name that falls is not something left.
        let old = ssh(&["diffie-hellman-group14-sha1"]);
        assert_eq!(without("DH", &old).state, STOPS);
    }

    #[test]
    fn a_family_matches_its_sizes() {
        let rules = Rules::load().expect("rules");
        let hit = |name, found| {
            Asked {
                name,
                rules: &rules,
                network: None,
            }
            .hit(found, Role::Signature)
        };
        assert_eq!(rules.meant("diffie-hellman").as_deref(), Some("DH"));
        for found in ["DH", "DH-2048", "DH-4096"] {
            assert_eq!(hit("DH", found), Hit::Yes, "{found}");
        }
        assert_eq!(hit("RSA", "RSA-2048"), Hit::Yes);
        assert_eq!(hit("RSA-2048", "RSA"), Hit::Maybe);
        assert_eq!(hit("RSA-2048", "RSA-4096"), Hit::No);
        assert_eq!(hit("P-256", "SecP256r1MLKEM768"), Hit::No);
        assert_eq!(hit("X25519", "X25519MLKEM768"), Hit::No);
        // The name of the signature and the name of its curve are the same key.
        for found in ["P-256", "P-384", "P-521", "secp256k1", "EC"] {
            assert_eq!(hit("ECDSA", found), Hit::Yes, "{found}");
            assert_eq!(hit("P-384", "ECDSA"), Hit::Maybe, "{found}");
        }
        for found in ["P-256", "Ed25519", "ECDSA", "static ECDH"] {
            assert_eq!(hit("EC", found), Hit::Yes, "{found}");
        }
        assert_eq!(hit("AES", "AES-128-GCM"), Hit::Yes);
        assert_eq!(hit("ECDSA", "RSA-2048"), Hit::No);
        assert_eq!(hit("ECDSA", "Ed25519"), Hit::No);
        let asked = Asked {
            name: "ECDH",
            rules: &rules,
            network: None,
        };
        assert_eq!(asked.hit("P-256", Role::KeyExchange), Hit::Yes);
        assert_eq!(asked.hit("P-256", Role::Signature), Hit::No);
        assert!(!asked.groups().is_empty());
    }

    #[test]
    fn a_certificate_falls_with_the_name_of_its_signature() {
        let place = Place {
            host: "a.example".to_owned(),
            port: 443,
            ..Place::default()
        };
        let key = |algorithm: &str| Use {
            algorithm: algorithm.to_owned(),
            written: algorithm.to_owned(),
            role: Role::Signature,
            place: place.clone(),
            standing: Standing::Chosen,
            certificate: Some(crate::model::Certificate::default()),
        };
        for (algorithm, name, expected) in [
            ("P-256", "ECDSA", STOPS),
            ("P-384", "EC", STOPS),
            ("RSA-2048", "ECDSA", WORKS),
        ] {
            let mut found = ssh(&[]);
            found.seen[0].service = Service::Tls;
            found.seen[0].uses = vec![key(algorithm)];
            found.seen[0].place = place.clone();
            // "EC" is also a key exchange, and there is no network to ask here.
            let line = without(name, &found);
            assert_eq!(line.state, expected, "{algorithm} without {name}");
        }
    }

    #[test]
    fn a_doubt_is_never_still_works() {
        assert_eq!(without("DH", &Found::default()).state, CANT_TELL);
        let parts = vec![works_with("X25519"), cant_tell("no answer in time")];
        let line = line("a.example:443".to_owned(), parts);
        assert_eq!((line.state, line.with), (CANT_TELL, None));
    }
}
