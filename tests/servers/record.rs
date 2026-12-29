//! Writes `tests/answers/recorded` again, from real servers that run on this machine for a second:
//!
//!     RECORD=1 cargo test --test servers record
//!     RECORD=weak cargo test --test servers record     only those with "weak" in their name
//!
//! It needs OpenSSL 3.5 or later, LibreSSL for what OpenSSL forgot, and sshd. Their paths can be
//! given in OPENSSL, LIBRESSL and SSHD. The keys are made, then thrown away: a file only holds what
//! any visitor can see.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use ciphound::look::tls::{self, Answer, Question};
use ciphound::look::{names, ssh};
use ciphound::net::{Failure, Network};
use ciphound::rules::Recipe;
use rustls::pki_types::ServerName;

use crate::RULES;
use crate::lab::{Chain, Folder, GOOD, free_port, local, program};
use crate::play::answers;

/// A site, played by the `s_server` of a library.
struct Site {
    host: &'static str,
    about: &'static str,
    /// The variable that gives its path.
    library: &'static str,
    options: &'static str,
    /// The changes that ciphound gives for nginx, made on this server too.
    changed: &'static [&'static str],
    chain: Chain,
}

const RSA: Chain = Chain {
    root: Some("rsa:4096"),
    middle: Some("rsa:2048"),
    site: "rsa:2048",
    ..GOOD
};
const P256: Chain = Chain {
    middle: Some("P-256"),
    begins: "20261210",
    ends: "20270620",
    ..GOOD
};
const OLD: Chain = Chain {
    is_public: false,
    is_forgotten: false,
    root: Some("rsa:2048"),
    middle: None,
    site: "rsa:1024",
    hash: "sha1",
    begins: "20200101",
    ends: "20300101",
};
const PRIVATE: Chain = Chain {
    is_public: false,
    root: Some("P-256"),
    middle: None,
    ..P256
};
const ALONE: Chain = Chain {
    is_public: false,
    root: None,
    middle: None,
    ..GOOD
};

const MODERN: &str = "-min_protocol TLSv1.2 -cipher ECDHE+AESGCM:ECDHE+CHACHA20";

const fn site(host: &'static str, about: &'static str, options: &'static str) -> Site {
    Site {
        host,
        about,
        library: "OPENSSL",
        options,
        changed: &[],
        chain: GOOD,
    }
}

const fn old_site(host: &'static str, about: &'static str, options: &'static str) -> Site {
    Site {
        library: "LIBRESSL",
        chain: OLD,
        ..site(host, about, options)
    }
}

const fn lab(host: &'static str, about: &'static str, options: &'static str) -> Site {
    Site {
        chain: ALONE,
        ..site(host, about, options)
    }
}

const SITES: &[Site] = &[
    site("good.example", "Nothing to change", MODERN),
    Site {
        chain: RSA,
        ..site(
            "classic.example",
            "Good, except that its library has no post-quantum",
            "-min_protocol TLSv1.2 -cipher ECDHE+AESGCM -groups X25519:prime256v1",
        )
    },
    // Each fix, before then after.
    site(
        "versions.example",
        "TLS 1.0 and TLS 1.1 are open",
        "-min_protocol TLSv1 -cipher ECDHE+AES:@SECLEVEL=0",
    ),
    Site {
        changed: &["versions"],
        ..site(
            "versions-changed.example",
            "The same one, after the change",
            "-min_protocol TLSv1 -cipher ECDHE+AES:@SECLEVEL=0",
        )
    },
    Site {
        chain: RSA,
        ..site(
            "ciphers.example",
            "Its list for TLS 1.2 is the one of ten years ago",
            "-min_protocol TLSv1.2 -cipher ALL:@SECLEVEL=0",
        )
    },
    Site {
        chain: RSA,
        changed: &["ciphers"],
        ..site(
            "ciphers-changed.example",
            "The same one, after the change",
            "-min_protocol TLSv1.2 -cipher ALL:@SECLEVEL=0",
        )
    },
    site(
        "groups.example",
        "It has post-quantum, and prefers something else",
        "-min_protocol TLSv1.2 -cipher ECDHE+AESGCM -groups X25519/X25519MLKEM768:prime256v1",
    ),
    Site {
        changed: &["groups"],
        ..site(
            "groups-changed.example",
            "The same one, after the change",
            "-min_protocol TLSv1.2 -cipher ECDHE+AESGCM -groups X25519/X25519MLKEM768:prime256v1",
        )
    },
    site(
        "tls12.example",
        "TLS 1.3 is off",
        "-min_protocol TLSv1.2 -max_protocol TLSv1.2 -cipher ECDHE+AESGCM",
    ),
    Site {
        changed: &["tls13"],
        ..site(
            "tls12-changed.example",
            "The same one, after the change",
            "-min_protocol TLSv1.2 -max_protocol TLSv1.2 -cipher ECDHE+AESGCM",
        )
    },
    // Certificates.
    Site {
        chain: P256,
        ..site(
            "p256.example",
            "Its authority is P-256, and it ends after the day of Chrome",
            MODERN,
        )
    },
    Site {
        chain: Chain {
            ends: "20270205",
            ..P256
        },
        ..site(
            "p256-short.example",
            "Its authority is P-256, and it ends before the day of Chrome",
            MODERN,
        )
    },
    Site {
        chain: Chain {
            root: Some("P-256"),
            ..P256
        },
        ..site("p256-root.example", "Even its root is P-256", MODERN)
    },
    Site {
        chain: Chain {
            begins: "20261005",
            ends: "20270103",
            ..GOOD
        },
        ..site("late.example", "Its certificate ends in five days", MODERN)
    },
    Site {
        chain: Chain {
            begins: "20260921",
            ends: "20261220",
            ..GOOD
        },
        ..site(
            "ended.example",
            "Its certificate ended, and TLS 1.0 and TLS 1.1 are open",
            "-min_protocol TLSv1 -cipher ECDHE+AES:@SECLEVEL=0",
        )
    },
    Site {
        chain: Chain {
            is_forgotten: true,
            ..P256
        },
        ..site(
            "forgotten.example",
            "It does not send its authority, that is P-256",
            MODERN,
        )
    },
    Site {
        chain: PRIVATE,
        ..site(
            "private.example",
            "Its authority is the one of a company, and it does not send it",
            MODERN,
        )
    },
    Site {
        chain: ALONE,
        ..site("alone.example", "Its certificate signs itself", MODERN)
    },
    // Old servers.
    old_site(
        "tls10.example",
        "Only TLS 1.0, with the ciphers of that time",
        "-tls1 -cipher AES128-SHA:DES-CBC3-SHA",
    ),
    old_site(
        "weak.example",
        "All that LibreSSL still knows: RC4, 3DES, TLS 1.0",
        "-cipher RC4-SHA:DES-CBC3-SHA:AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256",
    ),
    old_site(
        "null.example",
        "It accepts a connection without encryption",
        "-tls1_2 -cipher NULL-SHA256:ECDHE-RSA-AES128-GCM-SHA256",
    ),
    old_site(
        "anonymous.example",
        "It accepts a connection without a certificate",
        "-tls1_2 -cipher ADH-AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256",
    ),
    Site {
        library: "LIBRESSL",
        chain: Chain {
            middle: None,
            ..RSA
        },
        ..site(
            "triple.example",
            "It only accepts 3DES: no browser can open it",
            "-no_tls1_3 -cipher DES-CBC3-SHA",
        )
    },
    Site {
        chain: RSA,
        ..site(
            "rsa.example",
            "Only the key exchange where the certificate encrypts",
            "-min_protocol TLSv1.2 -max_protocol TLSv1.2 -cipher AES128-GCM-SHA256",
        )
    },
    // What a good first choice hides.
    Site {
        chain: RSA,
        ..site(
            "rsa-also.example",
            "It prefers a good key exchange, and still accepts the one where the certificate encrypts",
            "-min_protocol TLSv1.2 -cipher ECDHE+AESGCM:AES128-GCM-SHA256",
        )
    },
    Site {
        chain: RSA,
        changed: &["ciphers"],
        ..site(
            "rsa-also-changed.example",
            "The same one, after the change",
            "-min_protocol TLSv1.2 -cipher ECDHE+AESGCM:AES128-GCM-SHA256",
        )
    },
    Site {
        chain: RSA,
        ..site(
            "rsa-first.example",
            "TLS 1.3 is off, and it prefers the key exchange where the certificate encrypts",
            "-max_protocol TLSv1.2 -serverpref -cipher AES128-GCM-SHA256:ECDHE+AESGCM",
        )
    },
    Site {
        chain: RSA,
        ..site(
            "dh-first.example",
            "TLS 1.3 is off, and it prefers the old Diffie-Hellman, then the key of the certificate",
            "-max_protocol TLSv1.2 -serverpref -cipher \
             DHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256:ECDHE+AESGCM",
        )
    },
    Site {
        chain: RSA,
        ..site(
            "dh-also.example",
            "The same, with the old Diffie-Hellman and a prime of 1024 bits",
            "-min_protocol TLSv1.2 -dhparam dh1024.pem -cipher \
             ECDHE+AESGCM:DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0",
        )
    },
    Site {
        chain: RSA,
        ..site(
            "dh2048-also.example",
            "It prefers a good key exchange, and still accepts Diffie-Hellman with a prime of 2048 bits",
            "-min_protocol TLSv1.2 -cipher ECDHE+AESGCM:DHE-RSA-AES128-GCM-SHA256",
        )
    },
    Site {
        chain: RSA,
        ..site(
            "dh1024.example",
            "It prefers Diffie-Hellman, with a prime of 1024 bits",
            "-min_protocol TLSv1.2 -max_protocol TLSv1.2 -serverpref -dhparam dh1024.pem -cipher \
             DHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0",
        )
    },
    // For a client of today, nothing, or what the old Diffie-Hellman hides.
    Site {
        chain: RSA,
        ..site(
            "dh-only.example",
            "It only has the old Diffie-Hellman: a browser cannot open it",
            "-min_protocol TLSv1.2 -max_protocol TLSv1.2 -cipher DHE-RSA-AES128-GCM-SHA256",
        )
    },
    Site {
        chain: RSA,
        ..site(
            "dh-hides.example",
            "It prefers the old Diffie-Hellman, and has a curve behind it, with an old cipher",
            "-min_protocol TLSv1.2 -max_protocol TLSv1.2 -serverpref -cipher \
             DHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA",
        )
    },
    // The servers of https://arxiv.org/abs/2612.05462, where the right answer is known. The commands
    // are ours: they do what the table of the article says.
    lab(
        "kx-01.example",
        "No post-quantum",
        "-min_protocol TLSv1.2 -groups X25519:prime256v1",
    ),
    lab(
        "kx-02.example",
        "Post-quantum, or not",
        "-min_protocol TLSv1.2 -groups X25519MLKEM768:X25519:prime256v1",
    ),
    lab(
        "kx-02-t13.example",
        "The same, with TLS 1.3 only",
        "-min_protocol TLSv1.3 -groups X25519MLKEM768:X25519:prime256v1",
    ),
    lab(
        "kx-03.example",
        "It prefers X25519",
        "-min_protocol TLSv1.2 -groups X25519/X25519MLKEM768:prime256v1",
    ),
    lab(
        "kx-03a.example",
        "Its order means nothing: all are equal",
        "-min_protocol TLSv1.2 -groups X25519:X25519MLKEM768:prime256v1",
    ),
    lab(
        "kx-04.example",
        "Post-quantum only",
        "-min_protocol TLSv1.2 -groups X25519MLKEM768",
    ),
    lab(
        "kx-05.example",
        "A post-quantum that browsers do not offer",
        "-min_protocol TLSv1.2 -groups MLKEM768:X25519:prime256v1",
    ),
    lab(
        "pv-01.example",
        "TLS 1.2 only",
        "-min_protocol TLSv1.2 -max_protocol TLSv1.2 -groups X25519:prime256v1 -cipher \
         ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384",
    ),
    lab(
        "rt-01.example",
        "It asks to start again with post-quantum",
        "-min_protocol TLSv1.3 -groups X25519MLKEM768/X25519:prime256v1",
    ),
    lab(
        "rt-02.example",
        "It asks to start again with P-256, although it has post-quantum",
        "-min_protocol TLSv1.3 -groups prime256v1/X25519MLKEM768:X25519",
    ),
    lab(
        "rt-03.example",
        "The list of the library",
        "-min_protocol TLSv1.3 -groups DEFAULT",
    ),
];

/// An sshd, with these lines at the top of its settings.
struct Shell {
    host: &'static str,
    about: &'static str,
    lines: &'static [&'static str],
    /// The change that ciphound gives, above them.
    changed: &'static [&'static str],
}

const WEAK_SSH: &[&str] = &[
    "HostKeyAlgorithms +ssh-rsa",
    "KexAlgorithms +diffie-hellman-group14-sha1,diffie-hellman-group1-sha1",
    "Ciphers +3des-cbc",
];
const DH_ONLY: &[&str] =
    &["KexAlgorithms diffie-hellman-group14-sha256,diffie-hellman-group-exchange-sha256"];
const CURVES_ONLY: &[&str] = &["KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256"];

const SHELLS: &[Shell] = &[
    Shell {
        host: "ssh.example",
        about: "Nothing to change",
        lines: &[],
        changed: &[],
    },
    Shell {
        host: "ssh-weak.example",
        about: "Somebody added what OpenSSH had turned off",
        lines: WEAK_SSH,
        changed: &[],
    },
    Shell {
        host: "ssh-weak-changed.example",
        about: "The same one, after the change",
        lines: WEAK_SSH,
        changed: &["ssh lists"],
    },
    Shell {
        host: "ssh-dh.example",
        about: "Only the old Diffie-Hellman",
        lines: DH_ONLY,
        changed: &[],
    },
    Shell {
        host: "ssh-dh-changed.example",
        about: "The same one, after the change",
        lines: DH_ONLY,
        changed: &["ssh stops"],
    },
    Shell {
        host: "ssh-curves.example",
        about: "No post-quantum",
        lines: CURVES_ONLY,
        changed: &[],
    },
    Shell {
        host: "ssh-curves-changed.example",
        about: "The same one, after the change",
        lines: CURVES_ONLY,
        changed: &["ssh post-quantum"],
    },
];

#[test]
fn record() {
    let Ok(only) = env::var("RECORD") else {
        return;
    };
    let is_asked = |host: &str| only == "1" || host.contains(&only);
    let folder = Folder::new("record");
    for site in SITES.iter().filter(|site| is_asked(site.host)) {
        save(site.host, &record_site(site, &folder));
    }
    for shell in SHELLS.iter().filter(|shell| is_asked(shell.host)) {
        save(shell.host, &record_shell(shell, &folder));
    }
}

fn save(host: &str, text: &str) {
    let name = host.trim_end_matches(".example");
    let file = answers().join(format!("recorded/{name}.toml"));
    fs::write(file, text).expect("a file of answers");
}

/// The lines that ciphound gives for this product.
fn lines(product: &str, topic: &str) -> Vec<String> {
    let mut products = RULES.products.iter();
    let product = products.find(|known| known.name == product);
    // The versions of the programs that play here.
    let is_it = |recipe: &&Recipe| {
        let is_new = recipe.from < Some((10, 0)) && recipe.before.is_none();
        recipe.topics.iter().any(|known| known == topic) && is_new
    };
    let recipe = product.and_then(|product| product.recipes.iter().find(is_it));
    let lines = recipe.expect(topic).lines.iter();
    lines.map(|line| line.text.clone()).collect()
}

// --- a site --------------------------------------------------------------------------------------

/// "ssl_ciphers ECDHE+AESGCM;" as the options of `s_server` that do the same.
fn as_options(topic: &&str) -> Vec<String> {
    let line = lines("nginx", topic).remove(0);
    let (name, value) = line.trim_end_matches(';').split_once(' ').expect(&line);
    let value = value.trim_matches('"');
    let options = match (name, value) {
        ("ssl_protocols", "TLSv1.2 TLSv1.3") => {
            ["-min_protocol", "TLSv1.2", "-max_protocol", "TLSv1.3"].to_vec()
        }
        ("ssl_ciphers", value) => vec!["-cipher", value],
        // It has spaces, that OpenSSL does not need.
        ("ssl_ecdh_curve", value) => {
            return vec!["-groups".to_owned(), value.replace(' ', "")];
        }
        _ => panic!("{line}"),
    };
    options.into_iter().map(str::to_owned).collect()
}

fn record_site(site: &Site, folder: &Folder) -> String {
    let chain = &site.chain;
    folder.certify(chain, site.host);
    let changed: Vec<String> = site.changed.iter().flat_map(as_options).collect();
    let options = format!("{} {}", site.options, changed.join(" "));
    let options = options.trim_end();
    if options.contains("dh1024.pem") {
        folder.run(&program("OPENSSL"), "dhparam -out dh1024.pem 1024");
    }
    let (server, port) = (program(site.library), free_port());
    let accept = match site.library {
        // It has no option for one address.
        "LIBRESSL" => port.to_string(),
        _ if chain.middle.is_some() && !chain.is_forgotten => {
            format!("127.0.0.1:{port} -cert_chain middle.pem")
        }
        _ => format!("127.0.0.1:{port}"),
    };
    let start = "-cert site.pem -key site.key -www -quiet -no_ticket";
    let start = format!("s_server -accept {accept} {start} {options}");
    let _running = folder.start(&server, &start, port);

    let version = folder.run(&server, "version");
    let version: Vec<&str> = version.split_whitespace().take(2).collect();
    let how = format!("{}: s_server {options}", version.join(" "));
    let mut text = head(site.about, &how, site.host);
    if chain.is_public {
        write!(text, "roots = [\n{}]\n", hex_list(&[folder.der("root")])).expect("a text");
    }
    text += "\n[[port]]\nnumber = 443\n";
    let visit = record_visit(site.host, local(port));
    text += &visit;
    // Nobody asks question 10 when a client of today gets something.
    let is_refused = !visit.contains("[port.visit]");
    let last = is_refused.then_some(Question::NoFiniteField);
    let questions = [
        Question::PostQuantum,
        Question::OlderGroups,
        Question::Tls12,
        Question::WeakSuites,
        Question::Tls11,
        Question::Tls10,
        Question::RsaExchange,
        Question::FiniteField,
    ];
    for question in questions.into_iter().chain(last) {
        let hello = tls::client_hello(question, Some(site.host), &random());
        let is_done = |bytes: &[u8]| tls::read_answer(bytes).is_some();
        text += &says(question as u8, &exchange(local(port), &hello, is_done));
    }
    text
}

fn record_visit(host: &str, address: SocketAddr) -> String {
    let until = Instant::now() + Duration::from_secs(5);
    let name = ServerName::try_from(host).expect("a name");
    match tls::visit(&Network::default(), address, &name, true, until) {
        Answer::Hello(hello) => {
            let version = names::version(hello.version).expect("a version");
            let suite = names::suite(hello.suite).expect("a suite");
            let group = hello.group.and_then(names::group).expect("a group").0;
            format!(
                "\n[port.visit]\nversion = \"{version}\"\nsuite = \"{suite}\"\n\
                 group = \"{group}\"\ncertificates = [\n{}]\n",
                hex_list(&hello.certificates)
            )
        }
        Answer::Alert(alert) => says(Question::Visitor as u8, &[21, 3, 3, 0, 2, 2, alert]),
        Answer::Failed(Failure::Cut) => says(Question::Visitor as u8, &[]),
        other => panic!("{host}: {other:?}"),
    }
}

fn random() -> [u8; 64] {
    let mut bytes = [0; 64];
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.secure_random.fill(&mut bytes).expect("a number");
    bytes
}

/// What a server says, until it makes sense or stops.
fn exchange(address: SocketAddr, question: &[u8], is_done: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).expect("a connection");
    let patience = Some(Duration::from_secs(3));
    stream.set_read_timeout(patience).expect("a limit");
    stream.write_all(question).expect("a question");
    let mut bytes = Vec::new();
    let mut buffer = [0; 4096];
    while !is_done(&bytes) {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(size) => bytes.extend(&buffer[..size]),
            Err(error) if error.kind() == ErrorKind::ConnectionReset => break,
            Err(error) => panic!("{error}, after {} bytes", bytes.len()),
        }
    }
    bytes
}

// --- SSH -----------------------------------------------------------------------------------------

fn record_shell(shell: &Shell, folder: &Folder) -> String {
    let changed = shell.changed.iter();
    let mut lines: Vec<String> = changed.flat_map(|topic| lines("OpenSSH", topic)).collect();
    lines.extend(shell.lines.iter().map(|line| (*line).to_owned()));

    let (path, port) = (folder.path(), free_port());
    let mut settings = format!("{}\nPort {port}\nPidFile none\n", lines.join("\n"));
    settings += "ListenAddress 127.0.0.1\n";
    for kind in ["ed25519", "rsa", "ecdsa"] {
        let key = format!("{path}/{kind}");
        if !Path::new(&key).exists() {
            folder.run("ssh-keygen", &format!("-q -t {kind} -N '' -f {kind}"));
        }
        settings += &format!("HostKey {key}\n");
    }
    folder.write("sshd_config", &settings);
    let options = format!("-D -e -f {path}/sshd_config");
    let _running = folder.start(&program("SSHD"), &options, port);

    let is_done = |bytes: &[u8]| ssh::read_answer(bytes).is_some();
    let bytes = exchange(local(port), b"SSH-2.0-ciphound\r\n", is_done);
    let greeting = String::from_utf8_lossy(&bytes);
    let greeting = greeting.lines().next().unwrap_or_default();
    let how = match lines.is_empty() {
        true => format!("{greeting}, with its own settings"),
        false => format!(
            "{greeting}, with these lines:\n#   {}",
            lines.join("\n#   ")
        ),
    };
    let head = head(shell.about, &how, shell.host);
    format!("{head}\n[[port]]\nnumber = 22\n{}", says(0, &bytes))
}

// --- the file ------------------------------------------------------------------------------------

fn head(about: &str, how: &str, host: &str) -> String {
    format!("# {about}.\n#\n# Recorded from {how}\n\nhost = \"{host}\"\n")
}

fn says(to: u8, bytes: &[u8]) -> String {
    format!(
        "\n[[port.says]]\nto = {to}\nbytes = \"\"\"\n{}\"\"\"\n",
        hex(bytes)
    )
}

fn hex(bytes: &[u8]) -> String {
    let line = |line: &[u8]| {
        let line: String = line.iter().map(|byte| format!("{byte:02x}")).collect();
        line + "\n"
    };
    bytes.chunks(48).map(line).collect()
}

fn hex_list(list: &[Vec<u8>]) -> String {
    let texts = list
        .iter()
        .map(|bytes| format!("\"\"\"\n{}\"\"\",\n", hex(bytes)));
    texts.collect()
}
