//! Servers of mail: the same TLS as the one of a site, after a few words in clear. What only a browser
//! does is not said of them.

use ciphound::judge;
use ciphound::look::bom;
use ciphound::look::server::{self, Target};
use ciphound::model::{Report, State};
use ciphound::report::cyclonedx;
use ciphound::report::terminal::{self, Screen};

use crate::play::{self, Said, Then};
use crate::{RULES, SERVERS, TODAY};

const SMTP: [&str; 3] = [
    "220-one moment\r\n220 mail.example ESMTP\r\n",
    "250-mail.example\r\n250-SIZE 1000\r\n250 STARTTLS\r\n",
    "220 go\r\n",
];
const IMAP: [&str; 2] = ["* OK ready\r\n", "* CAPABILITY IMAP4rev1\r\na OK go\r\n"];
const POP3: [&str; 2] = ["+OK ready\r\n", "+OK go\r\n"];

fn mail(host: &str, port: u16) -> play::Server {
    let mut servers = SERVERS.iter();
    let server = servers.find(|server| server.host == host).expect(host);
    let mut server = server.clone();
    server.ports.retain(|port| port.number == 443);
    for found in &mut server.ports {
        found.number = port;
        found.in_clear = match port {
            25 | 587 => SMTP.map(str::to_owned).to_vec(),
            143 => IMAP.map(str::to_owned).to_vec(),
            110 => POP3.map(str::to_owned).to_vec(),
            _ => Vec::new(),
        };
    }
    server
}

fn ask(server: &play::Server) -> ciphound::errors::Result<Report> {
    let target = Target {
        host: server.host.clone(),
        port: Some(server.ports[0].number),
    };
    let (network, _) = play::network(server);
    let seen = server::look(&target, &network)?;
    Ok(judge::report(&target.to_string(), seen, &RULES, TODAY))
}

fn screen(report: &Report) -> String {
    let screen = Screen {
        width: 80,
        height: usize::MAX,
        color: false,
        ascii_only: false,
        everything: true,
        whippet: false,
    };
    let text = terminal::render(report, &RULES, screen);
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

const PORTS: [u16; 7] = [25, 587, 465, 143, 993, 110, 995];

#[test]
fn a_server_of_mail_gets_the_same_questions() {
    // `same_as` would play the site again: both have the same uses.
    let uses = |report: &Report| {
        let answers = report.ports.iter().flat_map(|port| &port.answers);
        let mut names: Vec<String> = answers
            .map(|it| format!("{} {}", it.found.algorithm, it.found.role.word()))
            .collect();
        names.sort();
        names
    };
    for host in ["good.example", "classic.example", "old.example"] {
        let site = uses(&ask(&mail(host, 8443)).expect(host));
        for port in PORTS {
            let report = ask(&mail(host, port)).unwrap_or_else(|error| panic!("{port}: {error}"));
            assert_eq!(uses(&report), site, "{host}:{port}");
            let is_clear = [25, 587, 143, 110].contains(&port);
            assert_eq!(
                screen(&report).contains("after STARTTLS"),
                is_clear,
                "{port}"
            );
        }
    }
}

/// Chrome does not read mail. Apple says that its Mail uses the same list, and a server that sends to
/// another one does not have to look.
#[test]
fn a_date_is_only_for_who_opens_it() {
    for port in PORTS {
        let report = ask(&mail("p256.example", port)).expect("an answer");
        let text = screen(&report);
        for browser in ["Chrome", "Edge", "Firefox", "Windows", "browser"] {
            assert!(!text.contains(browser), "{port}, {browser}: {text}");
        }
        let stops = report.fixes.iter().any(|fix| fix.state == State::Stops);
        assert_eq!(stops, port != 25, "{port}: {text}");
        let title = "Apple refuses the P-256 key of its authority";
        let is_said = report.fixes.iter().any(|fix| fix.title.starts_with(title));
        assert_eq!(is_said, port != 25, "{port}: {text}");
    }
    // The CBOM of the same server says the same.
    for port in PORTS {
        let report = ask(&mail("p256.example", port)).expect("an answer");
        let written = cyclonedx::render(&report, &RULES, "1.7");
        let found = bom::read("cbom.json", &written).expect("a CBOM");
        let again = judge::report("cbom.json", found.seen, &RULES, TODAY);
        let titles = |report: &Report| -> Vec<String> {
            report.fixes.iter().map(|fix| fix.title.clone()).collect()
        };
        assert_eq!(titles(&again), titles(&report), "{port}");
    }
    // The date of a certificate that ends before.
    let text = screen(&ask(&mail("p256-short.example", 993)).expect("an answer"));
    assert!(
        text.contains("Apple refuses a server with a P-256 authority"),
        "{text}"
    );
}

#[test]
fn the_change_is_for_a_server_of_mail() {
    for (port, product) in [
        (25, "Postfix"),
        (465, "Postfix"),
        (143, "Dovecot"),
        (995, "Dovecot"),
    ] {
        for host in [
            "versions.example",
            "ciphers.example",
            "rsa.example",
            "tls10.example",
        ] {
            let text = screen(&ask(&mail(host, port)).expect(host));
            for web in ["nginx", "Apache", "HAProxy", "Caddy", "browser", "site"] {
                assert!(!text.contains(web), "{host}:{port}, {web}: {text}");
            }
            assert!(text.contains(product), "{host}:{port}: {text}");
            // Between servers, a sender can give up TLS. A person who reads mail cannot.
            let can_lose = text.contains("can then come without TLS");
            assert_eq!(can_lose, port == 25, "{host}:{port}: {text}");
        }
    }
}

/// Postfix offers it by default, and says why: nobody has to check the certificate there.
#[test]
fn a_connection_without_a_certificate_is_usual_between_servers() {
    for (port, is_weak) in [(25, false), (587, true), (993, true)] {
        let report = ask(&mail("anonymous.example", port)).expect("an answer");
        let mut fixes = report.fixes.iter();
        let found = fixes.any(|fix| fix.title.contains("without a certificate"));
        assert_eq!(found, is_weak, "{port}: {:?}", report.fixes);
    }
}

#[test]
fn a_server_without_tls_says_so() {
    let with = |port: u16, lines: &[&str]| {
        let mut server = mail("good.example", port);
        server.ports[0].in_clear = lines.iter().map(|line| (*line).to_owned()).collect();
        ask(&server).expect_err("no TLS")
    };
    for (port, lines) in [
        (25, &["220 a\r\n", "250-a\r\n250 SIZE 1\r\n"][..]),
        (587, &["220 a\r\n", "502 what?\r\n"]),
        (143, &["* OK a\r\n", "a BAD what?\r\n"]),
        (110, &["+OK a\r\n", "-ERR what?\r\n"]),
    ] {
        let error = with(port, lines);
        assert!(
            error.message.contains("does not offer STARTTLS"),
            "{port}: {error}"
        );
        assert!(error.hint.contains("turn TLS on"), "{port}: {}", error.hint);
    }
    let error = with(25, &["554 not from there\r\n"]);
    assert!(
        error.message.contains("not answer as a server of mail"),
        "{error}"
    );
}

/// A Red Hat 9 says yes to TLS 1.0, then cannot sign: SHA-1 is off. Only a client that wants no
/// signature can open it.
#[test]
fn a_hello_that_nobody_can_finish_is_not_a_version() {
    let mut servers = SERVERS.iter();
    let server = servers.find(|server| server.host == "tls10.example");
    let server = server.expect("a server");
    let (tls11, tls10) = (6, 7);
    // The hello of a recorded server, without the rest, then the alert.
    let hello = |to: u8| {
        let mut says = server.ports[0].says.iter();
        let said = says.find(|said| said.to == Some(to));
        let bytes = &said.expect("an answer").bytes;
        let size = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
        bytes[..5 + size].to_vec()
    };
    let answer = |to: u8, bytes: Vec<u8>| Said {
        to: Some(to),
        bytes,
        then: Then::Cut,
    };
    let stops = |to: u8| {
        let hello = hello(tls10);
        answer(to, [&hello[..], &[21, 3, 1, 0, 2, 2, 80]].concat())
    };
    let refuses = |to: u8| answer(to, vec![21, 3, 1, 0, 2, 2, 40]);
    for (unsigned, is_accepted, is_doubt) in [
        ([refuses(11), refuses(12)], false, false),
        (
            [answer(11, hello(tls10)), answer(12, hello(tls10))],
            true,
            false,
        ),
        // It stops there too, and nobody knows why.
        ([stops(11), stops(12)], false, true),
    ] {
        let mut servers = SERVERS.iter();
        let good = servers.find(|server| server.host == "good.example");
        let mut good = good.expect("a server").clone();
        let says = &mut good.ports[0].says;
        says.splice(
            0..0,
            unsigned.into_iter().chain([stops(tls11), stops(tls10)]),
        );
        good.ports.truncate(1);
        good.ports[0].number = 8443;
        let report = ask(&good).expect("an answer");
        let text = screen(&report);
        assert_eq!(
            text.contains("TLS 1.0 is still accepted"),
            is_accepted,
            "{text}"
        );
        assert_eq!(
            text.contains("began, then stopped with the alert 80"),
            is_doubt,
            "{text}"
        );
    }
}
