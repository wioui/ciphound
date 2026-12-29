//! Is each of the ten questions right?

use std::sync::PoisonError;

use ciphound::model::{Report, Role, Service, Standing, State};

use crate::{RULES, SERVERS, ask, look, report};

/// The names of a role, each one once, from the worst to the best.
fn names(report: &Report, role: Role, is_it: impl Fn(Standing, State) -> bool) -> String {
    let mut found: Vec<(State, &str)> = Vec::new();
    for answer in report.ports.iter().flat_map(|port| &port.answers) {
        let name = answer.found.algorithm.as_str();
        let is_new = !found.iter().any(|(_, old)| *old == name);
        if answer.found.role == role && is_it(answer.found.standing, answer.state) && is_new {
            found.push((answer.state, name));
        }
    }
    found.sort_unstable();
    let names: Vec<&str> = found.into_iter().map(|(_, name)| name).collect();
    names.join(" ")
}

fn doubts(report: &Report) -> String {
    let doubts = report.ports.iter().flat_map(|port| &port.seen.not_read);
    let doubts: Vec<&str> = doubts.map(|doubt| doubt.what.word()).collect();
    doubts.join(", ")
}

/// The servers of https://arxiv.org/abs/2612.05462, and the answers that its table gives.
#[test]
fn the_servers_of_the_article() {
    for (host, gets, has_post_quantum, versions) in [
        ("kx-01", "X25519", false, "TLS 1.2 TLS 1.3"),
        ("kx-02", "X25519MLKEM768", true, "TLS 1.2 TLS 1.3"),
        ("kx-02-t13", "X25519MLKEM768", true, "TLS 1.3"),
        // A tool that only looks at what it gets says that these two cannot.
        ("kx-03", "X25519", true, "TLS 1.2 TLS 1.3"),
        ("rt-02", "P-256", true, "TLS 1.3"),
        ("kx-03a", "X25519MLKEM768", true, "TLS 1.2 TLS 1.3"),
        ("kx-04", "X25519MLKEM768", true, "TLS 1.3"),
        ("kx-05", "X25519", true, "TLS 1.2 TLS 1.3"),
        ("pv-01", "X25519", false, "TLS 1.2"),
        ("rt-01", "X25519MLKEM768", true, "TLS 1.3"),
        ("rt-03", "X25519MLKEM768", true, "TLS 1.3"),
    ] {
        let report = report(&format!("{host}.example"));
        let is_chosen = |standing, _| standing == Standing::Chosen;
        assert_eq!(names(&report, Role::KeyExchange, is_chosen), gets, "{host}");
        assert_eq!(
            names(&report, Role::Protocol, |_, _| true),
            versions,
            "{host}"
        );
        let exchanges = names(&report, Role::KeyExchange, |_, _| true);
        let mut exchanges = exchanges.split(' ');
        let found = exchanges.any(|name| {
            let known = RULES.algorithm(name);
            known.is_some_and(|(known, _)| known.is_post_quantum)
        });
        assert_eq!(found, has_post_quantum, "{host}");
        assert_eq!(doubts(&report), "", "{host}");
    }
}

#[test]
fn what_is_weak_is_found() {
    use Role::*;
    for (host, protocols, exchanges, encryption, signatures) in [
        ("versions", "TLS 1.0 TLS 1.1", "", "", ""),
        ("tls10", "TLS 1.0", "RSA-1024", "3DES", "RSA-1024 SHA-1"),
        (
            "weak",
            "TLS 1.0 TLS 1.1",
            "RSA-1024",
            "3DES",
            "RSA-1024 SHA-1",
        ),
        ("null", "", "RSA-1024", "NULL", "RSA-1024 SHA-1"),
        ("anonymous", "", "DH-1024", "", "RSA-1024 SHA-1 anonymous"),
        // Browsers get another key exchange than RSA from the first two, and can get it from the third.
        ("ciphers", "", "DH-3072", "", "anonymous"),
        ("rsa-also", "", "", "", ""),
        ("rsa-first", "", "RSA-2048", "", ""),
        // It said Diffie-Hellman to the client that offers all: a browser has no such thing, and nobody
        // knows what it gets.
        ("dh-first", "", "DH-2048 RSA-2048", "", ""),
        ("dh-also", "", "DH-1024", "", ""),
        ("dh2048-also", "", "", "", ""),
        ("dh-only", "", "DH-2048", "", ""),
        ("dh-hides", "", "DH-2048", "", ""),
        ("triple", "TLS 1.0 TLS 1.1", "RSA-2048", "3DES", ""),
        ("rsa", "", "RSA-2048", "", ""),
        ("dh1024", "", "DH-1024", "", ""),
        ("good", "", "", "", ""),
        ("ssh", "", "", "", ""),
        ("ssh-weak", "", "DH-1024 SHA-1", "3DES", "SHA-1"),
        ("ssh-first", "SSH 1", "", "", ""),
        ("ssh-terrapin", "", "", "ChaCha20-Poly1305", ""),
        ("ssh-nothing", "", "DH-1024 SHA-1", "3DES RC4", "DSA SHA-1"),
    ] {
        let report = report(&format!("{host}.example"));
        let weak = |role| names(&report, role, |_, state| state == State::Weak);
        let found = [
            weak(Protocol),
            weak(KeyExchange),
            weak(Encryption),
            weak(Signature),
        ];
        assert_eq!(
            found,
            [protocols, exchanges, encryption, signatures],
            "{host}"
        );
        // The JSON and the screens say the same: a softer state still says why.
        for answer in report.ports.iter().flat_map(|port| &port.answers) {
            let written = answer.found.written.as_str();
            let is_rsa = written.starts_with("TLS_RSA_WITH_");
            let is_old = is_rsa || written.starts_with("TLS_DHE_");
            let is_exchange = answer.found.role == KeyExchange;
            if is_old && is_exchange && answer.state == State::ReadableLater {
                let (hosts, says) = match is_rsa {
                    true => (
                        ["ciphers", "rsa-also"],
                        "the key of the server can read the past",
                    ),
                    false => (
                        ["ciphers", "dh2048-also"],
                        "Each connection has its own key",
                    ),
                };
                assert!(hosts.contains(&host), "{host}");
                assert!(answer.why.starts_with("The standard forbids it"));
                assert!(answer.why.contains(says), "{}", answer.why);
                assert!(
                    answer
                        .why
                        .ends_with("A browser of today does not use it here.")
                );
                let source = answer.source.as_ref().expect("a source");
                assert!(source.url.contains("rfc10015"), "{}", source.url);
            }
        }
    }
}

/// The certificates: who made them, how, and until when.
#[test]
fn what_a_certificate_shows() {
    for (host, key, authority, state, ends) in [
        ("good", "P-256", "P-384", State::Plan, "2027-02-26"),
        (
            "classic",
            "RSA-2048",
            "RSA-2048 RSA-4096",
            State::Plan,
            "2027-02-26",
        ),
        ("p256", "P-256", "P-256 P-384", State::Stops, "2027-06-20"),
        ("p256-root", "P-256", "P-256", State::Stops, "2027-06-20"),
        ("private", "P-256", "", State::Plan, "2027-06-20"),
        ("alone", "P-256", "", State::Plan, "2027-02-26"),
        ("ended", "P-256", "P-384", State::Plan, "2026-12-20"),
        ("weak", "RSA-1024", "", State::Weak, "2030-01-01"),
        // Only TLS 1.2 shows the certificate of this one: a visitor of today is refused.
        (
            "rsa",
            "RSA-2048",
            "RSA-2048 RSA-4096",
            State::Plan,
            "2027-02-26",
        ),
    ] {
        let report = report(&format!("{host}.example"));
        let answers = || report.ports[0].answers.iter();
        let mut keys = answers().filter(|answer| answer.found.role == Role::Signature);
        let site = &keys.next().expect("a key").found;
        let certificate = site.certificate.as_ref().expect("a certificate");
        assert_eq!(certificate.name, format!("{host}.example"));
        assert_eq!(
            (
                site.algorithm.as_str(),
                names(&report, Role::Authority, |_, _| true)
            ),
            { (key, authority.to_owned()) }
        );
        let worst = answers().filter(|answer| answer.found.certificate.is_some());
        assert_eq!(
            worst.map(|answer| answer.state).min(),
            Some(state),
            "{host}"
        );
        assert_eq!(certificate.ends.expect("a day").to_string(), ends, "{host}");
    }
}

/// "No" and "nobody knows" are not the same answer.
#[test]
fn a_doubt_is_said() {
    for (host, expected) in [
        ("good", ""),
        ("classic", ""),
        ("cuts-old", "weak ciphers, TLS 1.1, TLS 1.0"),
        ("cuts-new", "post-quantum"),
        ("dh-only", ""),
        ("dh-doubt", "what a browser gets"),
        // LibreSSL closes the connection when no group is common.
        ("weak", "the authority of the certificate, post-quantum"),
        ("private", "the authority of the certificate"),
        ("forgotten", "the authority of the certificate"),
        ("lost", "the IPv6 address, everything"),
        ("firewall", ""),
        ("unlucky", ""),
        ("triple", ""),
        ("ssh", "the size of the RSA key"),
        ("ssh-odd", ""),
    ] {
        assert_eq!(
            doubts(&report(&format!("{host}.example"))),
            expected,
            "{host}"
        );
    }
    let odd = report("ssh-odd.example");
    let unknown = |_, state| state == State::CantTell;
    assert_eq!(
        names(&odd, Role::KeyExchange, unknown),
        "##[error]stop $(touch /tmp/evil) frodo976-sha512@invented.example"
    );
}

/// A server that tells nothing is an error, that says what to do. Never "nothing to change".
#[test]
fn a_trouble_is_an_error() {
    for (host, message) in [
        (
            "silent",
            "silent.example does not answer. port 443: no answer in time",
        ),
        (
            "cut",
            "port 443: the server cut the connection, port 22: the server cut",
        ),
        (
            "endless",
            "it sent an answer that a client of today refuses, port 22: it sent \"SSH is only for",
        ),
        (
            "rubbish",
            "port 443: it sent something that is not TLS, port 22: it sent something",
        ),
        ("plain", "port 443: it sent \"HTTP/1.1 400 Bad Request\""),
        ("stranger", "port 443: it does not know this name"),
        (
            "nothing",
            "port 443: nothing listens there, port 22: nothing listens there",
        ),
        ("ssh-busy", "port 22: it sent \"Not allowed at this time\""),
    ] {
        let error = ask(&format!("{host}.example")).expect_err(host);
        assert_eq!(error.code, "no_answer", "{host}");
        assert!(error.message.contains(message), "{host}: {}", error.message);
        assert!(
            error.hint.contains("Check the name"),
            "{host}: {}",
            error.hint
        );
    }
}

/// Any network cuts a connection one day. The report must not depend on it.
#[test]
fn one_cut_changes_nothing() {
    let titles = |host| {
        let fixes = report(host).fixes.into_iter();
        fixes.map(|fix| fix.title).collect::<Vec<_>>()
    };
    assert_eq!(titles("unlucky.example"), titles("versions.example"));
    assert!(titles("firewall.example")[0].starts_with("something cuts the first message"));
}

#[test]
fn a_certificate_can_be_for_another_site() {
    for (host, expected) in [
        ("good.example", false),
        // "*.example"
        ("www.example", false),
        ("wrong.name.example", true),
    ] {
        let report = report(host);
        let answers = report.ports[0].answers.iter();
        let mut certificates = answers.filter_map(|answer| answer.found.certificate.as_ref());
        let site = certificates.next().expect("a certificate");
        assert_eq!(site.has_wrong_name, expected, "{host}");
        assert!(
            certificates.all(|it| it == site || !it.has_wrong_name),
            "{host}"
        );
    }
}

/// Ordinary connections only: a few to a site, one to an SSH, and never a login.
#[test]
fn nothing_more_than_a_visitor_sends() {
    for server in SERVERS.iter() {
        let (_, heard) = look(server);
        let heard = heard.lock().unwrap_or_else(PoisonError::into_inner);
        for (address, first) in heard.iter() {
            let is_ssh = first.starts_with(b"SSH-");
            let most = match (address.port(), is_ssh) {
                (22, _) => 1,
                // The first message of a visitor, and nine questions: each one again when it
                // was cut, and a smaller first message.
                _ => 21,
            };
            let there = heard.iter().filter(|(other, _)| other == address);
            assert!(there.count() <= most, "{address}");
            if is_ssh {
                let name = String::from_utf8_lossy(first);
                assert!(name.starts_with("SSH-2.0-ciphound_"), "{name}");
                assert_eq!(name.lines().count(), 1, "{name}");
            }
        }
    }
}

#[test]
fn two_addresses_can_be_two_servers() {
    let both = |host: &str| {
        let report = report(host);
        let answers = report.ports[0].answers.iter();
        let mut addresses: Vec<_> = answers.map(|answer| answer.found.place.address).collect();
        addresses.sort_unstable();
        addresses.dedup();
        addresses.len()
    };
    assert_eq!(both("split.example"), 2);
    assert_eq!(both("www.example"), 1);
    assert_eq!(both("lost.example"), 1);
}

#[test]
fn ssh_can_be_on_the_port_of_a_site() {
    let report = report("other-port.example");
    let ports: Vec<_> = report.ports.iter().map(|port| &port.seen).collect();
    assert_eq!(ports.len(), 1);
    assert_eq!((ports[0].service, ports[0].place.port), (Service::Ssh, 443));
}
