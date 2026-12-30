//! Joins what was seen with the rules. The same uses, the same rules and the same day give the same
//! answers: it reads nothing else.

use jiff::civil::Date;

use crate::fix;
use crate::look::names::STRICT;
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
        profile: None,
        mismatches: Vec::new(),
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
        claim.role == found.role
            && claim.service.is_none_or(|service| service == seen.service)
            && claim.is_about(known, size, &found.written)
    };
    if let Some(claim) = rules.weak.iter().find(is_about) {
        if is_for_old_clients(&found, size, seen) {
            let why = match found.written.starts_with(EPHEMERAL) {
                true => format!("{} {OWN_KEY} {READABLE_LATER} {NO_BROWSER}", claim.why),
                false => format!("{} {NO_BROWSER}", claim.why),
            };
            return is(State::ReadableLater, &why, Some(&claim.source));
        }
        return is(State::Weak, &claim.why, Some(&claim.source));
    }
    if is_open_to_terrapin(&found, seen)
        && let Some(flaw) = rules.flaw(TERRAPIN)
    {
        return Answer {
            flaw: Some(flaw.name.clone()),
            ..is(State::Weak, &flaw.why, Some(&flaw.source))
        };
    }
    let stops = rules
        .stops
        .iter()
        .filter(|stop| concerns(stop, &found, seen, &rules.client));
    let changes: Vec<Change> = stops.map(|stop| stop.change.clone()).collect();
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
    let is_old = ["TLS_RSA_WITH_", EPHEMERAL]
        .iter()
        .any(|start| found.written.starts_with(start));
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
fn concerns(stop: &Stop, found: &Use, seen: &Seen, client: &Client) -> bool {
    let is_named = stop
        .algorithm
        .as_ref()
        .is_none_or(|name| *name == found.algorithm)
        && stop
            .written
            .as_ref()
            .is_none_or(|pattern| matches(pattern, &found.written));
    if !is_named || stop.role != found.role {
        return false;
    }
    let certificate = found.certificate.as_ref();
    match stop.only {
        Only::Public => certificate.is_some_and(|it| it.public),
        Only::PublicRoot => certificate.is_some_and(|it| it.public && it.is_root),
        // Something that is refused hurts only when nothing else is left.
        Only::SshClient => {
            let offered = offered(seen, Role::KeyExchange);
            let both = |name: &&String| offered.contains(&name.as_str());
            let mut today = client.key_exchanges.iter().filter(both);
            let is_lost = |name: &String| {
                let pattern = stop.written.as_deref().unwrap_or("*");
                matches(pattern, name)
            };
            client.key_exchanges.contains(&found.written) && today.all(is_lost)
        }
    }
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
            address: None,
            line: 0,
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
                owner: String::new(),
                begins: None,
                ends: None,
                public,
                is_root,
                has_wrong_name: false,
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
