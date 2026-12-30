//! Each change repairs what it says: it is found before, and not after.

use ciphound::fix::TOPICS;
use ciphound::judge;
use ciphound::judge::NO_FINITE_FIELD;
use ciphound::look::server::{self, Target};
use ciphound::model::{Fix, Risk, State};

use crate::{RULES, SERVERS, TODAY, play, report};

/// What it is for, the server before, and the same server after the lines that ciphound gives.
/// `record.rs` reads these lines in the rules.
const CHANGES: &str = "
    versions         | versions     | versions-changed   | TLS 1.0 and TLS 1.1 are still
    ciphers          | ciphers      | ciphers-changed    | a connection without a certificate is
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
        (
            "rsa-also",
            "old clients can still use the key exchange RSA-2048",
        ),
        ("dh-also", "the key exchange DH-1024 is still accepted"),
        (
            "dh2048-also",
            "old clients can still use the key exchange DH-2048",
        ),
        (
            "ciphers",
            "a connection without a certificate is still accepted; \
             old clients can still use the key exchanges RSA-2048 and DH-2048",
        ),
    ] {
        let found = fixes(before);
        assert_eq!(found.len(), 1, "{before}: {found:?}");
        assert_eq!(found[0].title, title, "{before}");
    }
    assert_eq!(fixes("rsa-also-changed"), []);
}

/// An old key exchange, RSA or Diffie-Hellman, is an alarm when somebody gets it today: not when every
/// browser of today gets another one, and the key is long enough. What is weak next to it stays weak.
#[test]
fn only_what_old_clients_get_is_softer() {
    for (host, state, title) in [
        ("rsa-also", State::ReadableLater, "old clients can still"),
        ("dh2048-also", State::ReadableLater, "old clients can still"),
        // It was chosen, or a browser can get it, or the key is too short.
        ("rsa", State::Weak, "the key exchange RSA-2048 is still"),
        (
            "rsa-first",
            State::Weak,
            "the key exchange RSA-2048 is still",
        ),
        (
            "dh-first",
            State::Weak,
            "the key exchanges DH-2048 and RSA-2048 are still",
        ),
        ("weak", State::Weak, "3DES and the key exchange RSA-1024"),
        ("old", State::Weak, "3DES and the key exchange RSA-1024"),
        ("ciphers", State::Weak, "a connection without a certificate"),
        ("dh-also", State::Weak, "the key exchange DH-1024 is still"),
    ] {
        let found = fixes(host);
        let fix = found.iter().find(|fix| fix.title.starts_with(title));
        assert_eq!(fix.map(|fix| fix.state), Some(state), "{host}: {found:?}");
    }
    // `--fail-on weak` and `--fail-on stops` read the worst state, and no longer fail for it.
    for host in ["rsa-also", "dh2048-also"] {
        let report = report(&format!("{host}.example"));
        let states = report.ports[0].answers.iter().map(|answer| answer.state);
        assert_eq!(states.min(), Some(State::ReadableLater), "{host}");
    }
}

/// A browser of today does not have the old Diffie-Hellman. The title only names those that a source
/// speaks of, and only when nothing else is left for them.
#[test]
fn a_site_with_only_the_old_diffie_hellman_is_closed() {
    let first = |host| fixes(host).remove(0);
    let fix = first("dh-only");
    let title = "only the key exchange DH-2048 is accepted, and Chrome and Firefox refuse it";
    assert_eq!((fix.state, fix.title.as_str()), (State::Weak, title));
    let proofs = NO_FINITE_FIELD.map(|name| RULES.flaw(name).expect(name));
    assert_eq!(fix.source.as_ref(), Some(&proofs[0].source));
    for proof in proofs {
        let browser = proof.name.split(' ').next().expect("a name");
        assert!(title.contains(browser) && proof.why.starts_with(browser));
    }
    // Something is left, or nobody knows.
    for host in ["dh-hides", "dh-doubt", "dh-first"] {
        let titles: Vec<String> = fixes(host).into_iter().map(|fix| fix.title).collect();
        assert!(titles[0].ends_with("still accepted"), "{host}: {titles:?}");
        assert!(!titles.concat().contains("refuse"), "{host}: {titles:?}");
    }
}

/// The free way is first, and it says who is refused. It is a choice.
#[test]
fn cloudflare_has_a_free_way_and_a_paid_one() {
    let found = fixes("club.edge");
    let [fix] = &found[..] else {
        panic!("{found:?}");
    };
    assert_eq!((fix.state, fix.risk), (State::ReadableLater, Risk::Ask));
    let free = &fix.change;
    assert_eq!(free.lines, ["TLS 1.3: On", "Minimum TLS Version: TLS 1.3"]);
    for said in ["It is free", "Every client without TLS 1.3 is then refused"] {
        assert!(free.say.contains(said), "{}", free.say);
    }
    assert!(!free.say.contains("Advanced Certificate Manager"));
    let [(name, paid)] = &fix.others[..] else {
        panic!("{:?}", fix.others);
    };
    assert_eq!(name, "Paid");
    assert!(paid.say.contains("Advanced Certificate Manager"));
    assert_eq!(
        paid.lines,
        ["Cipher suites: Configure, by security level, Modern"]
    );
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

/// The lines for an SSH on another port do not go in the file of port 22: that could close the door that
/// somebody uses to repair the other one.
#[test]
fn an_ssh_on_another_port_has_its_own_file() {
    let mut servers = SERVERS.iter();
    let server = servers.find(|server| server.host == "ssh-weak.example");
    let mut server = server.expect("a server").clone();
    for port in &mut server.ports {
        port.number = 2222;
    }
    let (network, _) = play::network(&server);
    let target = Target::parse("ssh-weak.example:2222").expect("a place");
    let seen = server::look(&target, &network).expect("an answer");
    let found = judge::report("ssh-weak.example:2222", seen, &RULES, TODAY).fixes;
    assert!(!found.is_empty());
    for fix in &found {
        let all = std::iter::once(&fix.change).chain(fix.others.iter().map(|(_, steps)| steps));
        for steps in all.filter(|steps| !steps.lines.is_empty()) {
            assert!(steps.say.contains("on port 2222"), "{}", steps.say);
            assert!(steps.say.contains("ps ax | grep sshd"), "{}", steps.say);
            assert!(!steps.say.contains('{'), "{}", steps.say);
            let then = steps.then.join("\n");
            assert!(then.contains("sshd -t -f FILE"), "{then}");
            assert!(!then.contains("systemctl reload"), "{then}");
        }
    }
    // Port 22 has the usual file.
    for fix in fixes("ssh-weak") {
        assert!(
            fix.change.say.contains("/etc/ssh/sshd_config"),
            "{}",
            fix.change.say
        );
        assert!(!fix.change.then.join("").contains('{'));
    }
}
