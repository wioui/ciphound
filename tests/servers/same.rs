//! One certificate, one answer: from the server, from its files, and from its CBOM.

use std::fs;

use ciphound::judge;
use ciphound::look::{bom, files};
use ciphound::model::{Fix, Report};
use ciphound::report::cyclonedx;

use crate::{RULES, SERVERS, TODAY, look, play};

/// What each view says of a certificate: its change, then its dates, without the names of places.
fn about_certificates(report: &Report) -> Vec<String> {
    // Behind a provider, the change is a setting, and not a new certificate.
    let of_certificate = |fix: &&Fix| {
        let words = ["its authority", "its root", "the certificate"];
        words.iter().any(|word| fix.title.contains(word))
    };
    let fixes = report.fixes.iter().filter(of_certificate);
    let mut found: Vec<String> = fixes
        .map(|fix| format!("{:?} {:?} {}", fix.state, fix.when, fix.title))
        .collect();
    for event in &report.events {
        // "The certificate of a.example at 192.0.2.1 ends"
        let what = event.what.split(" at ").next().unwrap_or_default();
        let what = what.trim_end_matches(" ends");
        found.push(format!("{} {what} {}", event.day, event.is_refusal));
    }
    found.sort();
    found.dedup();
    found
}

/// Base64, in lines of 64 letters.
fn pem(der: &[u8]) -> String {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for bytes in der.chunks(3) {
        let number = bytes
            .iter()
            .fold(0_usize, |n, byte| n << 8 | usize::from(*byte));
        let number = number << (8 * (3 - bytes.len()));
        for at in 0..4 {
            let letter = LETTERS[number >> (18 - 6 * at) & 63];
            text.push(if at > bytes.len() {
                '='
            } else {
                char::from(letter)
            });
        }
    }
    let lines: Vec<&str> = (0..text.len())
        .step_by(64)
        .map(|at| &text[at..text.len().min(at + 64)])
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

#[test]
fn a_server_its_files_and_its_cbom_say_the_same() {
    let mut count = 0;
    let place = std::env::temp_dir().join(format!("ciphound-same-{}", std::process::id()));
    for server in SERVERS.iter() {
        let host = server.host.as_str();
        let visits = server.ports.iter().filter_map(|port| port.visit.as_ref());
        let chains: Vec<&Vec<Vec<u8>>> = visits.map(|visit| &visit.certificates).collect();
        let (Some(chain), true) = (chains.first(), chains.len() == 1) else {
            continue;
        };
        let Ok(live) = look(server).0 else {
            continue;
        };
        let expected = about_certificates(&live);
        if expected.is_empty() {
            continue;
        }

        for version in cyclonedx::VERSIONS {
            let written = cyclonedx::render(&live, &RULES, version);
            let found = bom::read("cbom.json", &written).expect("a CBOM");
            let again = judge::report("cbom.json", found.seen, &RULES, TODAY);
            assert_eq!(
                about_certificates(&again),
                expected,
                "{host}, CBOM {version}"
            );
        }

        // Two addresses can have two certificates: a file is about one of them.
        if server.ports.iter().any(|port| port.only.is_some()) {
            continue;
        }

        // All in one file, the authority first, and each in its file, in both forms.
        let (network, _) = play::network(server);
        let whole: String = chain.iter().map(|der| pem(der)).collect();
        let turned: String = chain.iter().rev().map(|der| pem(der)).collect();
        let alone = |ending: &str, content: &dyn Fn(&[u8]) -> Vec<u8>| {
            let files = chain.iter().enumerate();
            let files = files.map(|(at, der)| (format!("{at}.{ending}"), content(der)));
            files.collect::<Vec<(String, Vec<u8>)>>()
        };
        for (form, written) in [
            (
                "one file",
                vec![("chain.pem".to_owned(), whole.into_bytes())],
            ),
            (
                "turned",
                vec![("chain.pem".to_owned(), turned.into_bytes())],
            ),
            ("PEM", alone("pem", &|der| pem(der).into_bytes())),
            ("DER", alone("der", &|der| der.to_vec())),
        ] {
            fs::create_dir_all(&place).expect("a folder");
            for (name, content) in &written {
                fs::write(place.join(name), content).expect("a file");
            }
            let found = files::look(&place, &network.roots).expect("a folder");
            let of_files = judge::report("x", found.seen, &RULES, TODAY);
            fs::remove_dir_all(&place).expect("the end");
            assert_eq!(about_certificates(&of_files), expected, "{host}, {form}");
        }
        count += 1;
    }
    assert!(count > 30, "{count}");
}
