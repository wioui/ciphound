//! Each change repairs what it says: it is found before, and not after.

use ciphound::fix::TOPICS;
use ciphound::model::Fix;

use crate::report;

/// What it is for, the server before, and the same server after the lines that ciphound gives.
/// `record.rs` reads these lines in the rules.
const CHANGES: &str = "
    versions         | versions     | versions-changed   | TLS 1.0 and TLS 1.1 are still
    ciphers          | ciphers      | ciphers-changed    | a connection without a certificate and
    groups           | groups       | groups-changed     | TLS uses X25519, although it can do
    upgrade          | classic      | good               | TLS uses X25519, and has no post-quantum
    tls13            | tls12        | tls12-changed      | TLS uses X25519. Without TLS 1.3
    authority        | p256         | good               | Chrome, Edge, Firefox and Apple refuse
    large message    | firewall     | good               | something cuts the first message
    ssh lists        | ssh-weak     | ssh-weak-changed   | SSH still offers
    ssh terrapin     | ssh-terrapin | ssh                | SSH is open to the Terrapin flaw
    ssh stops        | ssh-dh       | ssh-dh-changed     | SSH only has the old Diffie-Hellman
    ssh post-quantum | ssh-curves   | ssh-curves-changed | SSH uses curve25519-sha256, and has no
";

fn fixes(host: &str) -> Vec<Fix> {
    report(&format!("{host}.example")).fixes
}

#[test]
fn a_change_repairs_what_it_says() {
    let mut topics = Vec::new();
    for line in CHANGES.trim().lines() {
        let parts: Vec<&str> = line.split('|').map(str::trim).collect();
        let [topic, before, after, title] = parts[..] else {
            panic!("{line}");
        };
        let found = fixes(before);
        assert_eq!(found.len(), 1, "{before}: {found:?}");
        assert!(found[0].title.starts_with(title), "{}", found[0].title);
        assert!(!found[0].change.say.is_empty(), "{before}");
        assert!(!found[0].undo.is_empty(), "{before}");
        assert_eq!(fixes(after), [], "{after}");
        topics.push(topic);
    }
    assert_eq!(topics, TOPICS);
}

/// A server names the one suite that it prefers. What it accepts behind a good first choice is
/// found too.
#[test]
fn a_good_first_choice_hides_nothing() {
    for (before, title) in [
        ("rsa-also", "the key exchange RSA-2048 is still accepted"),
        ("dh-also", "the key exchange DH-1024 is still accepted"),
        (
            "ciphers",
            "a connection without a certificate and the key exchanges RSA-2048 and DH-2048 are \
             still accepted",
        ),
    ] {
        let found = fixes(before);
        assert_eq!(found.len(), 1, "{before}: {found:?}");
        assert_eq!(found[0].title, title, "{before}");
    }
    assert_eq!(fixes("rsa-also-changed"), []);
}

/// What to say first is what closes the door to visitors.
#[test]
fn the_worst_is_first() {
    for (host, first) in [
        ("old", "TLS 1.0 and TLS 1.1 are still accepted"),
        ("tls10", "only TLS 1.0 answers, and browsers refuse it"),
        ("weak", "TLS 1.0 and TLS 1.1 are still accepted"),
        ("split", "only TLS 1.0 answers, and browsers refuse it"),
        ("triple", "only 3DES is accepted, and browsers refuse it"),
        ("ended", "the certificate ended"),
    ] {
        let fixes = fixes(host);
        assert!(fixes.len() > 1, "{host}");
        assert_eq!(fixes[0].title, first, "{host}");
        // A certificate that ends comes before what is only weak.
        let rest = &fixes[usize::from(host == "ended")..];
        assert!(rest.is_sorted_by_key(|fix| (fix.state, fix.when)));
    }
}
