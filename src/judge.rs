//! Joins what was seen with the rules. The same uses, the same rules and the same day give the same
//! answers: it reads nothing else.

use jiff::civil::Date;

use crate::fix;
use crate::look::mail;
use crate::look::names::{self, STRICT};
use crate::model::{
    Answer, Change, Judged, Origin, Report, Role, Seen, Service, Source, Standing, State, Use,
};
use crate::rules::{Claim, Client, Only, Rules, Stop, matches};

/// The names of the flaws in the rules.
pub const TERRAPIN: &str = "Terrapin";
pub const LARGE_MESSAGE: &str = "large first message";
/// The browsers without the old Diffie-Hellman of TLS 1.2. Each one has its proof.
pub const NO_FINITE_FIELD: [&str; 2] = ["Chrome without DHE", "Firefox without DHE"];

const READABLE_LATER: &str = "What is recorded today can be read with a large quantum computer.";
const OWN_KEY: &str =
    "Each connection has its own key, so the key of the server does not open the past.";
const NO_BROWSER: &str = "A browser of today does not use it here.";
const NO_CLIENT: &str = "A client of today does not use it here.";
const ANONYMOUS: &str = "anonymous";
/// The name of the reason in the rules.
const NOT_CHECKED: &str = "mail between servers";
/// The old Diffie-Hellman with a key for each connection. The one without, `TLS_DH_*`, is static or
/// anonymous.
const EPHEMERAL: &str = "TLS_DHE_";
const PLAN: &str = "A large quantum computer breaks it. Nothing refuses it yet.";
const UNKNOWN: &str = "ciphound does not know this name.";

pub fn report(target: &str, seen: Vec<Seen>, rules: &Rules, day: Date) -> Report {
    let ports: Vec<Judged> = seen.into_iter().map(|seen| judge(seen, rules)).collect();
    Report {
        target: target.to_owned(),
        title: target.to_owned(),
        notes: Vec::new(),
        day,
        rules: rules.read,
        fixes: fix::fixes(&ports, rules, day),
        events: fix::events(&ports, rules, day),
        ports,
        ..Report::default()
    }
}

pub fn judge(seen: Seen, rules: &Rules) -> Judged {
    let chosen = chosen(&seen, &rules.client);
    let answers = seen.uses.iter().map(|found| {
        let is_chosen = chosen.contains(&(found.role, found.written.as_str()));
        let found = Use {
            standing: match is_chosen {
                true => Standing::Chosen,
                false => found.standing,
            },
            ..found.clone()
        };
        answer(found, &seen, rules)
    });
    let answers = answers.collect();
    Judged { seen, answers }
}

/// The names that an SSH server offers for a role.
fn offered(seen: &Seen, role: Role) -> Vec<&str> {
    // A tool or a file already says what comes first.
    let is_ssh = seen.service == Service::Ssh && seen.origin == Origin::Server;
    let uses = seen
        .uses
        .iter()
        .filter(|found| is_ssh && found.role == role);
    uses.map(|found| found.written.as_str()).collect()
}

/// What a visitor of an SSH server gets: the first name of its own list that the server has too.
fn chosen<'a>(seen: &'a Seen, client: &Client) -> Vec<(Role, &'a str)> {
    let mut chosen = Vec::new();
    for (role, list) in [
        (Role::KeyExchange, &client.key_exchanges),
        (Role::Signature, &client.host_keys),
        (Role::Encryption, &client.ciphers),
        (Role::Hash, &client.macs),
    ] {
        let offered = offered(seen, role);
        let find = |name: &String| offered.iter().find(|offered| *offered == name);
        let Some(name) = list.iter().find_map(find) else {
            continue;
        };
        chosen.push((role, *name));
        // These two check the messages themselves: the list of hashes is not read.
        if role == Role::Encryption && (name.contains("poly1305") || name.contains("-gcm")) {
            break;
        }
    }
    chosen
}

fn answer(found: Use, seen: &Seen, rules: &Rules) -> Answer {
    let is = |state, why: &str, source: Option<&Source>| Answer {
        found: found.clone(),
        state,
        why: why.to_owned(),
        flaw: None,
        changes: Vec::new(),
        source: source.cloned(),
    };
    let Some((known, size)) = rules.algorithm(&found.algorithm) else {
        return is(State::CantTell, UNKNOWN, None);
    };
    let is_about = |claim: &&Claim| {
        let signer = found
            .certificate
            .as_ref()
            .map(|it| it.issuer_owner.as_str());
        let is_signer = |owner: &String| signer.is_some_and(|signer| signer.starts_with(owner));
        claim.role == found.role
            && claim.service.is_none_or(|service| service == seen.service)
            && claim.signer.as_ref().is_none_or(is_signer)
            && claim.is_about(known, size, &found.written)
    };
    // It is weak because nobody can check who the server is. There, nobody has to.
    if found.algorithm == ANONYMOUS
        && found.place.mail_port() == Some(mail::BETWEEN_SERVERS)
        && let Some(flaw) = rules.flaw(NOT_CHECKED)
    {
        return is(State::Fine, &flaw.why, Some(&flaw.source));
    }
    let stops = rules
        .stops
        .iter()
        .filter(|stop| concerns(stop, &found, seen, rules));
    let mut changes: Vec<Change> = stops.map(|stop| stop.change.clone()).collect();
    // The proof is the one of the nearest day.
    changes.sort_by_key(|change| change.when);
    if let Some(claim) = rules.weak.iter().find(is_about) {
        if is_for_old_clients(&found, size, seen) {
            let nobody = if seen.is_mail() {
                NO_CLIENT
            } else {
                NO_BROWSER
            };
            let why = match !found.written.starts_with("TLS_RSA_") {
                true => format!("{} {OWN_KEY} {READABLE_LATER} {nobody}", claim.why),
                false => format!("{} {nobody}", claim.why),
            };
            return is(State::ReadableLater, &why, Some(&claim.source));
        }
        return Answer {
            changes,
            ..is(State::Weak, &claim.why, Some(&claim.source))
        };
    }
    if is_open_to_terrapin(&found, seen)
        && let Some(flaw) = rules.flaw(TERRAPIN)
    {
        return Answer {
            flaw: Some(flaw.name.clone()),
            ..is(State::Weak, &flaw.why, Some(&flaw.source))
        };
    }
    if let Some(first) = changes.first() {
        return Answer {
            source: Some(first.source.clone()),
            changes,
            ..is(State::Stops, "", None)
        };
    }
    let is_used = found.role == Role::KeyExchange && found.standing == Standing::Chosen;
    if known.falls_to_quantum && is_used {
        return is(State::ReadableLater, READABLE_LATER, Some(&known.source));
    }
    if let Some(claim) = rules.old.iter().find(is_about) {
        return is(State::Plan, &claim.why, Some(&claim.source));
    }
    // A doubt is never shown as fine.
    if let Some(claim) = rules.unclear.iter().find(is_about) {
        return is(State::CantTell, &claim.why, Some(&claim.source));
    }
    if known.falls_to_quantum {
        return is(State::Plan, PLAN, Some(&known.source));
    }
    is(State::Fine, "", Some(&known.source))
}

/// An old key exchange of TLS 1.2, RSA or Diffie-Hellman, on a server where every client of today gets
/// another one. Only the connections of an old client can be read later.
///
/// A doubt is enough for "no": a key or a prime of an unknown size, and a server that does not show
/// what it prefers.
fn is_for_old_clients(found: &Use, size: Option<usize>, seen: &Seen) -> bool {
    let address = found.place.address;
    // An export suite of RSA makes a small key of its own, and its name is not here. For
    // Diffie-Hellman, the size is the one of the prime that the server sent.
    // Between servers of mail, nobody has to check who the other one is.
    let is_between = found.place.mail_port() == Some(mail::BETWEEN_SERVERS);
    let is_old = ["TLS_RSA_WITH_", EPHEMERAL]
        .iter()
        .any(|start| found.written.starts_with(start))
        || is_between && found.written.starts_with("TLS_DH_anon_WITH_");
    let is_long = size.is_some_and(|size| size >= 2048);
    let is_better = |other: &Use| {
        other.role == Role::KeyExchange
            && other.standing == Standing::Chosen
            && other.place.address == address
            // TLS 1.3, or TLS 1.2 with a curve: browsers do not have the old Diffie-Hellman.
            && (other.written.starts_with("TLS_ECDHE_") || !other.written.starts_with("TLS_"))
    };
    seen.origin == Origin::Server
        && found.role == Role::KeyExchange
        && found.standing == Standing::Offered
        && is_old
        && is_long
        && seen.uses.iter().any(is_better)
        && !seen.prefers_old.contains(&address)
}

/// ChaCha20, or CBC with one kind of hash, when the server does not count its messages from the
/// start: https://terrapin-attack.com
fn is_open_to_terrapin(found: &Use, seen: &Seen) -> bool {
    let is_strict = seen.uses.iter().any(|other| other.algorithm == STRICT);
    if seen.service != Service::Ssh || found.role != Role::Encryption || is_strict {
        return false;
    }
    let hashes = offered(seen, Role::Hash);
    let is_after = |name: &&str| name.ends_with("-etm@openssh.com");
    found.written == "chacha20-poly1305@openssh.com"
        || found.written.ends_with("-cbc") && hashes.iter().any(is_after)
}

/// Is this use one of those that somebody will refuse?
fn concerns(stop: &Stop, found: &Use, seen: &Seen, rules: &Rules) -> bool {
    let is_refused = |stop: &Stop, name: &str| {
        stop.written.is_empty() || stop.written.iter().any(|pattern| matches(pattern, name))
    };
    let mut algorithm = stop.algorithm.iter();
    if stop.role != found.role
        || !algorithm.all(|name| *name == found.algorithm)
        || !is_refused(stop, names::first_word(&found.written))
    {
        return false;
    }
    let certificate = found.certificate.as_ref();
    // No browser opens a server of mail. Its programs do, and not on the port between servers.
    let is_of_web = matches!(stop.only, Only::Public | Only::PublicRoot);
    if is_of_web
        && let Some(port) = found.place.mail_port()
        && !(stop.mail && port != mail::BETWEEN_SERVERS)
    {
        return false;
    }
    // Something that is refused hurts only when nothing else is left.
    match &stop.only {
        Only::Public => certificate.is_some_and(|it| it.public),
        Only::PublicRoot => certificate.is_some_and(|it| it.public && it.is_root),
        Only::SshClient => {
            let client = &rules.client.key_exchanges;
            let server = whole_list(found, seen, true);
            let both = |name: &&String| server.contains(&name.as_str());
            let mut today = client.iter().filter(both);
            // Without the list of a server, nothing is left to compare with: that is no refusal.
            !server.is_empty()
                && client
                    .iter()
                    .any(|name| name == names::first_word(&found.written))
                && today.all(|name| is_refused(stop, name))
        }
        Only::SshServer => {
            let client = whole_list(found, seen, false);
            !client.is_empty() && client.iter().all(|name| is_refused(stop, name))
        }
        Only::Host(host) => {
            // It can refuse several names, each with its rule.
            let is_lost = |name: &&str| {
                let mut same = rules.stops.iter();
                same.any(|other| {
                    other.only == stop.only && other.role == stop.role && is_refused(other, name)
                })
            };
            let client = whole_list(found, seen, false);
            is_for(&found.place.visits, host) && !client.is_empty() && client.iter().all(is_lost)
        }
    }
}

/// The names of the same list as this one: what a server or a client says that it has, or a line of
/// its settings. Empty when the rest is not known: a line with "+" or "^" keeps the default list.
fn whole_list<'a>(found: &Use, seen: &'a Seen, is_server: bool) -> Vec<&'a str> {
    if seen.service != Service::Ssh {
        return Vec::new();
    }
    let is_of = |other: &&Use| match seen.origin {
        Origin::Server => is_server,
        Origin::Tool => !is_server && other.standing != Standing::Written,
        Origin::File => {
            let line = other.written.split_once(" in: ").map(|(_, line)| line);
            let value = line.and_then(|line| line.split([' ', '\t', '=']).nth(1));
            names::is_sshd(&seen.place.host) == is_server
                && other.place == found.place
                && value.is_some_and(|value| !value.starts_with(['+', '^']))
        }
        Origin::Bom => false,
    };
    let is_of = |other: &&Use| other.role == found.role && is_of(other);
    // The use itself can be a line that a tool does not follow.
    if !is_of(&found) {
        return Vec::new();
    }
    let uses = seen.uses.iter().filter(is_of);
    uses.map(|other| names::first_word(&other.written))
        .collect()
}

/// Is a line of the settings of a client for this server? "Host *" and no "Host" are for all.
pub fn is_for(visits: &str, host: &str) -> bool {
    let mut is_named = visits.is_empty();
    for pattern in visits.split_whitespace() {
        match pattern.strip_prefix('!') {
            Some(pattern) if matches(pattern, host) => return false,
            Some(_) => {}
            // "ssh.github.com" is the other door of GitHub.
            None => is_named |= matches(pattern, host) || pattern.ends_with(&format!(".{host}")),
        }
    }
    is_named
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::model::{Certificate, Place};

    fn seen(service: Service, uses: &[(&str, Role, &str)]) -> Seen {
        let place = Place {
            host: "a.example".to_owned(),
            port: 22,
            ..Place::default()
        };
        let uses = uses.iter().map(|(algorithm, role, written)| Use {
            algorithm: (*algorithm).to_owned(),
            written: (*written).to_owned(),
            role: *role,
            place: place.clone(),
            standing: Standing::Offered,
            certificate: None,
        });
        Seen {
            origin: Origin::Server,
            program: None,
            holder: None,
            service,
            uses: uses.collect(),
            place,
            greeting: None,
            cuts_browsers: Vec::new(),
            prefers_old: Vec::new(),
            not_read: Vec::new(),
        }
    }

    /// "The next ssh turns it off" is only for who has nothing else.
    #[test]
    fn a_client_stops_only_when_nothing_else_is_left() {
        let rules = Rules::load().expect("rules");
        let offers = |names: &[&str], visits: &str, origin: Origin| {
            let uses = names.iter().map(|name| ("", Role::KeyExchange, *name));
            let uses: Vec<(&str, Role, &str)> = uses.collect();
            let mut found = seen(Service::Ssh, &uses);
            found.origin = origin;
            found.place = Place::file(".ssh/config", 0);
            for one in &mut found.uses {
                let parts = names::ssh_key_exchange(&one.written).expect("a name");
                one.algorithm.clone_from(&parts[0].0);
                one.place = Place {
                    visits: visits.to_owned(),
                    ..Place::file(".ssh/config", 3)
                };
                if origin == Origin::File {
                    one.written += &format!(" in: KexAlgorithms {}", names.join(","));
                }
            }
            let answers = judge(found, &rules).answers;
            let mut changes = answers.iter().flat_map(|answer| &answer.changes);
            let first = changes.clone().map(|change| change.when).min();
            changes
                .find(|it| Some(it.when) == first)
                .map(|it| it.who.clone())
        };
        let exchange = "diffie-hellman-group-exchange-sha256";
        let modern = "mlkem768x25519-sha256";
        let curve = "curve25519-sha256";
        let strong = "ecdh-sha2-nistp384";
        for (names, visits, expected) in [
            // The defaults of Debian 13 and of Red Hat 10 hold old names, after good ones.
            (&[modern, curve, exchange][..], "", None),
            (&[strong, curve, exchange], "", None),
            (&[curve, exchange], "", Some("OpenSSH")),
            (&[exchange], "github.com", Some("GitHub")),
            (&[exchange], "ssh.github.com", Some("GitHub")),
            (&[exchange], "*", Some("GitHub")),
            (&[exchange], "gitlab.example", Some("OpenSSH")),
            (&[exchange], "* !github.com", Some("OpenSSH")),
            (&[exchange, curve], "github.com", Some("OpenSSH")),
            (&[exchange, modern], "github.com", None),
        ] {
            for origin in [Origin::Tool, Origin::File] {
                let who = offers(names, visits, origin);
                assert_eq!(who.as_deref(), expected, "{names:?} for {visits:?}");
            }
        }
    }

    fn states(seen: Seen) -> Vec<(String, State, Standing)> {
        let rules = Rules::load().expect("rules");
        let answers = judge(seen, &rules).answers.into_iter();
        let short = answers.map(|a| (a.found.algorithm, a.state, a.found.standing));
        short.collect()
    }

    fn state(algorithm: &str, role: Role, written: &str, standing: Standing) -> State {
        let mut seen = seen(Service::Tls, &[(algorithm, role, written)]);
        seen.uses[0].standing = standing;
        states(seen)[0].1
    }

    #[test]
    fn each_state() {
        use Role::*;
        use Standing::*;
        for (algorithm, role, written, standing, expected) in [
            ("TLS 1.0", Protocol, "TLS 1.0", Offered, State::Weak),
            ("TLS 1.2", Protocol, "TLS 1.2", Offered, State::Plan),
            ("TLS 1.3", Protocol, "TLS 1.3", Chosen, State::Fine),
            (
                "X25519",
                KeyExchange,
                "x25519",
                Chosen,
                State::ReadableLater,
            ),
            ("X25519", KeyExchange, "x25519", Offered, State::Plan),
            ("X25519MLKEM768", KeyExchange, "", Chosen, State::Fine),
            ("DH-2048", KeyExchange, "ffdhe2048", Offered, State::Plan),
            ("DH-1024", KeyExchange, "", Offered, State::Weak),
            (
                "DH-4096",
                KeyExchange,
                "TLS_DHE_RSA_WITH_X",
                Offered,
                State::Weak,
            ),
            (
                "RSA-4096",
                KeyExchange,
                "TLS_RSA_WITH_X",
                Chosen,
                State::Weak,
            ),
            ("RSA-4096", Signature, "", Chosen, State::Plan),
            ("RSA-2048", Signature, "", Chosen, State::Plan),
            ("RSA-1024", Signature, "", Chosen, State::Weak),
            ("RSA-1024", Authority, "", Chosen, State::Weak),
            ("P-256", Signature, "", Chosen, State::Plan),
            // A private authority: nobody said that they would refuse it.
            ("P-256", Authority, "", Chosen, State::Plan),
            ("SHA-1", Signature, "ecdsa-with-SHA1", Chosen, State::Weak),
            // HMAC does not need what SHA-1 lost.
            ("SHA-1", Hash, "hmac-sha1", Offered, State::Fine),
            ("AES-128-GCM", Encryption, "", Chosen, State::Fine),
            (
                "AES-128-CBC",
                Encryption,
                "TLS_RSA_WITH_X",
                Offered,
                State::Plan,
            ),
            ("RC4", Encryption, "", Offered, State::Weak),
            ("P-255", KeyExchange, "", Chosen, State::CantTell),
        ] {
            let found = state(algorithm, role, written, standing);
            assert_eq!(found, expected, "{algorithm} {role:?} {written}");
        }
    }

    #[test]
    fn an_old_key_exchange_is_softer_when_only_old_clients_get_it() {
        use Role::KeyExchange;
        type Edit<'a> = &'a dyn Fn(&mut Seen);
        let first = |(algorithm, written): (&str, &str), change: Edit| {
            let mut seen = seen(
                Service::Tls,
                &[
                    (algorithm, KeyExchange, written),
                    ("X25519MLKEM768", KeyExchange, "X25519MLKEM768"),
                ],
            );
            seen.uses[1].standing = Standing::Chosen;
            change(&mut seen);
            let rules = Rules::load().expect("rules");
            let answer = judge(seen, &rules).answers.remove(0);
            (answer.state, answer.why)
        };
        let rsa = ("RSA-2048", "TLS_RSA_WITH_AES_128_GCM_SHA256");
        let dh = ("DH-2048", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256");
        let curve = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
        let other = Some(IpAddr::from([192, 0, 2, 1]));
        let changes: [(&str, Edit); 6] = [
            ("chosen", &|seen| seen.uses[0].standing = Standing::Chosen),
            ("nothing else chosen", &|seen| {
                seen.uses[1].standing = Standing::Offered;
            }),
            // Browsers do not have it: nobody knows what they get.
            ("the old Diffie-Hellman is chosen", &|seen| {
                "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384".clone_into(&mut seen.uses[1].written);
            }),
            ("another address", &|seen| {
                seen.uses[1].place.address = other;
            }),
            ("the server prefers an old one", &|seen| {
                seen.prefers_old.push(None);
            }),
            ("a file", &|seen| seen.origin = Origin::File),
        ];
        for old in [rsa, dh] {
            assert_eq!(first(old, &|_| {}).0, State::ReadableLater, "{old:?}");
            let with_curve = first(old, &|seen| curve.clone_into(&mut seen.uses[1].written));
            assert_eq!(with_curve.0, State::ReadableLater, "{old:?}");
            for (what, change) in changes {
                assert_eq!(first(old, change).0, State::Weak, "{old:?}: {what}");
            }
        }
        for (what, old) in [
            ("a short key", ("RSA-1024", rsa.1)),
            ("a key of an unknown size", ("RSA", rsa.1)),
            (
                "an export suite",
                ("RSA-2048", "TLS_RSA_EXPORT_WITH_RC4_40_MD5"),
            ),
            ("a short prime", ("DH-2047", dh.1)),
            ("a prime that was not read", ("DH", dh.1)),
            ("static", ("static DH", "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA")),
            ("static", ("DH-2048", "TLS_DH_RSA_WITH_AES_128_CBC_SHA")),
            ("anonymous", ("DH-2048", "TLS_DH_anon_WITH_AES_128_CBC_SHA")),
        ] {
            assert_eq!(first(old, &|_| {}).0, State::Weak, "{what}");
        }

        // Only with RSA does the key of the server open the past.
        let past = "who gets the key of the server can read the past";
        assert!(first(rsa, &|_| {}).1.contains(past));
        let why = first(dh, &|_| {}).1;
        assert!(!why.contains(past), "{why}");
        assert!(
            why.contains(OWN_KEY) && why.contains(READABLE_LATER),
            "{why}"
        );
    }

    #[test]
    fn a_public_authority_stops_on_a_day() {
        let rules = Rules::load().expect("rules");
        let names = |public, is_root| {
            let mut seen = seen(Service::Tls, &[("P-256", Role::Authority, "prime256v1")]);
            seen.uses[0].certificate = Some(Certificate {
                name: "WE1".to_owned(),
                public,
                is_root,
                ..Certificate::default()
            });
            let answer = judge(seen, &rules).answers.remove(0);
            let names = answer.changes.into_iter().map(|change| change.who);
            (answer.state, names.collect::<Vec<_>>().join(" "))
        };
        let browsers = "Chrome Edge Firefox Apple";
        assert_eq!(names(true, false), (State::Stops, browsers.to_owned()));
        assert_eq!(
            names(true, true),
            (State::Stops, format!("Windows {browsers}"))
        );
        assert_eq!(names(false, true), (State::Plan, String::new()));
    }

    /// What one authority announced is not said of the certificates of the others.
    #[test]
    fn the_date_of_an_authority_is_for_its_own_certificates() {
        let rules = Rules::load().expect("rules");
        let says = |signer: &str, key: &str, written: &str| {
            let mut seen = seen(Service::Tls, &[(key, Role::Signature, written)]);
            seen.uses[0].certificate = Some(Certificate {
                issuer_owner: signer.to_owned(),
                public: true,
                ..Certificate::default()
            });
            let answer = judge(seen, &rules).answers.remove(0);
            assert_eq!(answer.state, State::Plan, "{signer}, {key}");
            answer.why.contains("AWS")
        };
        assert!(says("Amazon", "P-256", "prime256v1"));
        for signer in ["Let's Encrypt", "Google Trust Services", ""] {
            assert!(!says(signer, "P-256", "prime256v1"), "{signer}");
        }
        assert!(!says("Amazon", "RSA-2048", "RSA"));
    }

    #[test]
    fn a_visitor_gets_the_first_name_of_its_own_list() {
        use Role::*;
        let list = [
            ("P-256", KeyExchange, "ecdh-sha2-nistp256"),
            ("X25519", KeyExchange, "curve25519-sha256"),
            ("RSA", Signature, "rsa-sha2-256"),
            ("Ed25519", Signature, "ssh-ed25519"),
            (
                "strict key exchange",
                Protocol,
                "kex-strict-s-v00@openssh.com",
            ),
            ("AES-256-GCM", Encryption, "aes256-gcm@openssh.com"),
            (
                "ChaCha20-Poly1305",
                Encryption,
                "chacha20-poly1305@openssh.com",
            ),
            ("SHA-256", Hash, "hmac-sha2-256"),
        ];
        let chosen = |list: &[(&str, Role, &str)]| {
            let found = states(seen(Service::Ssh, list)).into_iter();
            let chosen = found.filter(|(_, _, standing)| *standing == Standing::Chosen);
            chosen
                .map(|(name, _, _)| name)
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(chosen(&list), "X25519 Ed25519 ChaCha20-Poly1305");
        // Another cipher needs a hash.
        let mut other = list;
        other[5] = ("AES-256-CTR", Encryption, "aes256-ctr");
        other[6] = ("SHA-512", Hash, "hmac-sha2-512");
        assert_eq!(chosen(&other), "X25519 Ed25519 AES-256-CTR SHA-256");
    }

    #[test]
    fn old_diffie_hellman_stops_only_when_nothing_else_is_left() {
        use Role::KeyExchange;
        let list = [
            ("DH-2048", KeyExchange, "diffie-hellman-group14-sha256"),
            ("DH-2048", KeyExchange, "diffie-hellman-group14-sha1"),
            ("SHA-1", KeyExchange, "diffie-hellman-group14-sha1"),
            ("X25519", KeyExchange, "curve25519-sha256"),
        ];
        let found = |list: &[(&str, Role, &str)]| {
            let found = states(seen(Service::Ssh, list)).into_iter();
            found.map(|(_, state, _)| state).collect::<Vec<_>>()
        };
        use State::*;
        assert_eq!(found(&list), [Plan, Plan, Weak, ReadableLater]);
        assert_eq!(found(&list[..3]), [Stops, Plan, Weak]);
        // The ssh of today already refuses this one: nothing changes for it.
        assert_eq!(found(&list[1..3]), [Plan, Weak]);
    }

    #[test]
    fn terrapin_needs_its_conditions() {
        use Role::*;
        let chacha = (
            "ChaCha20-Poly1305",
            Encryption,
            "chacha20-poly1305@openssh.com",
        );
        let cbc = ("AES-256-CBC", Encryption, "aes256-cbc");
        let after = ("SHA-256", Hash, "hmac-sha2-256-etm@openssh.com");
        let before = ("SHA-256", Hash, "hmac-sha2-256");
        let strict = (STRICT, Protocol, "kex-strict-s-v00@openssh.com");
        let first = |list: &[(&str, Role, &str)]| states(seen(Service::Ssh, list))[0].1;
        assert_eq!(first(&[chacha]), State::Weak);
        assert_eq!(first(&[chacha, strict]), State::Fine);
        assert_eq!(first(&[cbc, before]), State::Plan);
        assert_eq!(first(&[cbc, after]), State::Weak);
        assert_eq!(first(&[cbc, after, strict]), State::Plan);
    }
}
