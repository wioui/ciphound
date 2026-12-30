//! The changes of `rules/products`, made on the real programs: found before, gone after.
//!
//!     cargo test --test servers products -- --ignored --nocapture
//!
//! It needs Docker, for three small images: `docker rmi $(docker images -q ciphound-lab)` removes
//! them. ciphound itself runs here, as for a visitor.

use std::net::TcpStream;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ciphound::judge;
use ciphound::look::server::{self, Target};
use ciphound::model::{Fix, Report, Steps};
use ciphound::net::Network;
use ciphound::report::words;

use crate::lab::{Chain, Folder, GOOD, free_port, local};
use crate::{RULES, TODAY, play};

const DOCKERFILE: &str = include_str!("Dockerfile");
/// The last Debian, and the one before: it has no post-quantum. In a Red Hat, a policy turns it off.
const DEBIAN: &str = "debian:trixie-slim";
const OLD_DEBIAN: &str = "debian:bookworm-slim";
const RED_HAT: &str = "almalinux:9";

/// A product, its system, and the lines of its settings that somebody wrote ten years ago.
const CASES: &str = "
    nginx   | debian  | ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; & ssl_ciphers ECDHE+AES:@SECLEVEL=0;
    nginx   | debian  | ssl_ciphers ALL:@SECLEVEL=0;
    nginx   | debian  | ssl_ecdh_curve X25519/X25519MLKEM768;
    nginx   | debian  | ssl_protocols TLSv1.2;
    nginx   | old     |
    nginx   | red hat |
    Apache  | debian  | SSLProtocol -all +TLSv1 +TLSv1.1 +TLSv1.2 +TLSv1.3 & SSLCipherSuite ECDHE+AES:@SECLEVEL=0
    Apache  | debian  | SSLCipherSuite AES128-GCM-SHA256
    Apache  | debian  | SSLOpenSSLConfCmd Curves X25519/X25519MLKEM768
    Apache  | debian  | SSLProtocol -all +TLSv1.2
    Apache  | old     |
    HAProxy | debian  | ssl-default-bind-options ssl-min-ver TLSv1.0 & ssl-default-bind-ciphers ECDHE+AES:@SECLEVEL=0
    HAProxy | debian  | ssl-default-bind-ciphers ALL:@SECLEVEL=0
    HAProxy | debian  | ssl-default-bind-curves X25519/X25519MLKEM768
    HAProxy | debian  | ssl-default-bind-options ssl-max-ver TLSv1.2
    HAProxy | old     |
    Caddy   | debian  | protocols tls1.2 tls1.2
    Caddy   | debian  | curves x25519
    OpenSSH | debian  | HostKeyAlgorithms +ssh-rsa & KexAlgorithms +diffie-hellman-group14-sha1 & Ciphers +3des-cbc
    OpenSSH | debian  | KexAlgorithms diffie-hellman-group14-sha256
    OpenSSH | debian  | KexAlgorithms curve25519-sha256
    OpenSSH | old     | KexAlgorithms diffie-hellman-group14-sha256
    OpenSSH | old     | KexAlgorithms curve25519-sha256
    OpenSSH | red hat | Include /etc/crypto-policies/back-ends/opensshserver.config
    Postfix | debian  | tls_medium_cipherlist = aNULL:-aNULL:ALL:@SECLEVEL=0
    Postfix | debian  | smtpd_tls_protocols = <=TLSv1.2
    Postfix | old     |
    Postfix | red hat |
    Dovecot | debian  | ssl_min_protocol = TLSv1 & ssl_cipher_list = ALL:@SECLEVEL=0
    Dovecot | debian  | ssl_curve_list = X25519/X25519MLKEM768
";

/// The port, the command, the file of settings, and all that it needs around the lines.
fn product(name: &str) -> (u16, &'static str, &'static str, &'static str) {
    match name {
        "nginx" => (
            443,
            "nginx",
            "/etc/nginx/nginx.conf",
            "daemon off;\nevents {}\nhttp {\nLINES\nserver {\nlisten 443 ssl;\n\
             ssl_certificate /lab/sent.pem;\nssl_certificate_key /lab/site.key;\n}\n}\n",
        ),
        "Apache" => (
            443,
            "apachectl -DFOREGROUND",
            "/etc/apache2/mods-available/ssl.conf",
            "LINES\n<VirtualHost *:443>\nSSLEngine on\nSSLCertificateFile /lab/sent.pem\n\
             SSLCertificateKeyFile /lab/site.key\n</VirtualHost>\n",
        ),
        "HAProxy" => (
            443,
            "haproxy -f /etc/haproxy/haproxy.cfg",
            "/etc/haproxy/haproxy.cfg",
            "global\nLINES\ndefaults\nmode http\ntimeout connect 5s\ntimeout client 5s\n\
             timeout server 5s\nfrontend site\nbind :443 ssl crt /lab/all.pem\n",
        ),
        "Caddy" => (
            443,
            "caddy run --config /etc/caddy/Caddyfile",
            "/etc/caddy/Caddyfile",
            "https://lab.example {\ntls /lab/sent.pem /lab/site.key {\nLINES\n}\n}\n",
        ),
        "OpenSSH" => (
            22,
            "/usr/sbin/sshd -D -e",
            "/etc/ssh/sshd_config",
            "LINES\nHostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_rsa_key\n",
        ),
        "Postfix" => (
            25,
            "postfix start-fg",
            "/etc/postfix/main.cf",
            "maillog_file = /dev/stdout\nmyhostname = lab.example\ninet_interfaces = all\n\
             inet_protocols = ipv4\nmydestination =\nsmtpd_tls_security_level = may\n\
             smtpd_relay_restrictions = reject\nsmtpd_tls_chain_files = /lab/site.key, /lab/sent.pem\nLINES\n",
        ),
        "Dovecot" => (
            143,
            "dovecot -F",
            "/etc/dovecot/dovecot.conf",
            "dovecot_config_version = 2.4.0\ndovecot_storage_version = 2.4.0\nprotocols = imap\n\
             log_path = /dev/stderr\nssl = yes\nssl_server_cert_file = /lab/sent.pem\n\
             ssl_server_key_file = /lab/site.key\npassdb static {\npassword = lab\n}\nLINES\n",
        ),
        other => panic!("{other}?"),
    }
}

/// A server in its container, that stops with the test.
struct Server<'a> {
    folder: &'a Folder,
    name: String,
    port: u16,
    inside: u16,
}

impl Drop for Server<'_> {
    fn drop(&mut self) {
        self.folder.run("docker", &format!("rm -f {}", self.name));
    }
}

/// The name of an image: "debian-trixie-slim".
fn image(system: &str) -> String {
    format!("ciphound-lab:{}", system.replace(':', "-"))
}

impl<'a> Server<'a> {
    fn start(folder: &'a Folder, product: &str, system: &str, lines: &[String]) -> Self {
        let (inside, command, file, _) = self::product(product);
        write(folder, product, lines);
        let port = free_port();
        let name = format!("ciphound-{port}");
        let path = folder.path();
        let options = format!(
            "run -d --name {name} --memory 256m -p 127.0.0.1:{port}:{inside} -v {path}:/lab \
             -v {path}/settings:{file} {} {command}",
            image(system)
        );
        folder.run("docker", &options);
        Self {
            folder,
            name,
            port,
            inside,
        }
    }

    /// What ciphound says of it.
    fn report(&self) -> Report {
        let port = self.port;
        let network = Network {
            resolver: Arc::new(|_, port| Ok(vec![local(port)])),
            connector: Arc::new(move |_, patience| {
                TcpStream::connect_timeout(&local(port), patience)
            }),
            roots: play::roots(&[self.folder.der("root")]),
            ..Network::default()
        };
        let name = format!("lab.example:{}", self.inside);
        let target = Target::parse(&name).expect("a target");
        // It needs a moment to start, or to read its new settings.
        thread::sleep(Duration::from_millis(500));
        for _ in 0..40 {
            if let Ok(seen) = server::look(&target, &network) {
                return judge::report(&name, seen, &RULES, TODAY);
            }
            thread::sleep(Duration::from_millis(250));
        }
        let log = self.folder.run("docker", &format!("logs {}", self.name));
        panic!("{} does not answer: {log}", self.name);
    }

    fn run(&self, command: &str) {
        // Nothing answers to `systemctl` in a container: it starts again instead.
        if command.starts_with("systemctl") {
            let options = format!("restart -t 0 {}", self.name);
            self.folder.run("docker", &options);
            return;
        }
        // A pipe needs a shell, as in the terminal of its owner.
        let options = format!("exec {} sh -c", self.name);
        self.folder.run_with("docker", &options, command);
    }
}

fn write(folder: &Folder, product: &str, lines: &[String]) {
    let (.., around) = self::product(product);
    folder.write("settings", &around.replace("LINES", &lines.join("\n")));
}

/// The settings after the change, made as its sentence says: instead of the lines that start with
/// the same word, or "remove the curves line".
fn changed(lines: &[String], steps: &Steps) -> Vec<String> {
    let first = |line: &str| line.split(' ').next().unwrap_or_default().to_owned();
    let mut gone: Vec<String> = steps.lines.iter().map(|line| first(line)).collect();
    let words: Vec<&str> = steps.say.split(' ').collect();
    if gone.is_empty()
        && let Some(at) = words.iter().position(|word| *word == "line")
    {
        gone.push(words[at - 1].to_owned());
    }
    let kept = lines.iter().filter(|line| !gone.contains(&first(line)));
    steps.lines.iter().chain(kept).cloned().collect()
}

/// The way of this system when it has its own, then the way of this product. nginx is the example
/// of the first screen, and an SSH server gives its name.
fn steps_for<'a>(system: &str, product: &str, fix: &'a Fix) -> (&'a Steps, bool) {
    let other = |name: &str| {
        let mut others = fix.others.iter();
        others.find(|(other, _)| other == name).map(|it| &it.1)
    };
    if product == "Postfix" {
        let old = other("Postfix 3.5").filter(|_| system == "Red Hat");
        return (old.unwrap_or(&fix.change), false);
    }
    match other(system) {
        Some(steps) => (steps, true),
        None => (other(product).unwrap_or(&fix.change), false),
    }
}

#[test]
#[ignore = "it needs Docker"]
fn products() {
    let folder = Folder::new("products");
    // With RSA, a server can still accept the key exchange where the certificate encrypts.
    let chain = Chain {
        site: "rsa:2048",
        ..GOOD
    };
    folder.certify(&chain, "lab.example");
    let both = [folder.read("sent.pem"), folder.read("site.key")].concat();
    folder.write("all.pem", &String::from_utf8(both).expect("a text"));
    folder.write("Dockerfile", DOCKERFILE);
    for system in [DEBIAN, OLD_DEBIAN, RED_HAT] {
        let options = format!("--build-arg SYSTEM={system} -t {}", image(system));
        folder.run("docker", &format!("build -q {options} ."));
    }
    let mut tried: Vec<Steps> = Vec::new();
    // ONLY=Postfix is for one product.
    let only = std::env::var("ONLY").unwrap_or_default();
    let cases = CASES.trim().lines().map(str::trim);
    for case in cases.filter(|case| case.starts_with(&only)) {
        tried.extend(repair(&folder, case));
    }
    if !only.is_empty() {
        return;
    }
    // Every change that has something to type was tried.
    for product in RULES.products.iter() {
        for recipe in product.recipes.iter().filter(|it| !it.then.is_empty()) {
            let lines = recipe.lines.iter().map(|line| line.text.as_str());
            let is_it = |steps: &Steps| match recipe.lines.is_empty() {
                true => steps.say == words::sentence(&recipe.say),
                false => {
                    let made = steps.lines.iter().map(String::as_str);
                    made.len() == recipe.lines.len()
                        && made
                            .zip(lines.clone())
                            .all(|(made, line)| is_made(made, line))
                }
            };
            assert!(tried.iter().any(is_it), "{}: {recipe:?}", product.name);
        }
    }
}

/// Is this the line of the recipe? For SSH, "-" and "^" were done on the list of the server, and the
/// line is whole.
fn is_made(made: &str, line: &str) -> bool {
    let parts = |line: &str| -> Option<(String, String)> {
        let (key, value) = line.split_once(' ')?;
        Some((key.to_owned(), value.to_owned()))
    };
    let (Some((key, value)), Some((old_key, old))) = (parts(made), parts(line)) else {
        return made == line;
    };
    let mut names = value.split(',');
    if let Some(first) = old.strip_prefix('^') {
        return key == old_key && value.starts_with(&format!("{first},"));
    }
    let Some(patterns) = old.strip_prefix('-') else {
        return made == line;
    };
    let is_out = |name: &str| {
        let mut patterns = patterns.split(',');
        patterns.any(|pattern| match pattern.split_once('*') {
            Some((start, end)) => name.starts_with(start) && name.ends_with(end),
            None => name == pattern,
        })
    };
    key == old_key && names.all(|name| !name.is_empty() && !is_out(name))
}

const NO_POST_QUANTUM: &str = "has no post-quantum";

/// Do what ciphound says until nothing is left, and return what was done.
fn repair(folder: &Folder, case: &str) -> Vec<Steps> {
    let parts: Vec<&str> = case.split('|').map(str::trim).collect();
    let [product, system, lines] = parts[..] else {
        panic!("{case}");
    };
    let (system, name) = match system {
        "old" => (OLD_DEBIAN, "Debian"),
        "red hat" => (RED_HAT, "Red Hat"),
        _ => (DEBIAN, "Debian"),
    };
    let lines = lines.split(" & ").map(str::to_owned);
    let mut lines: Vec<String> = lines.filter(|line| !line.is_empty()).collect();
    // The change for post-quantum names the versions that can take it, and stops the others.
    let mut is_too_old = product == "Postfix" && system != DEBIAN;
    let mut server = Server::start(folder, product, system, &lines);
    let mut done: Vec<Steps> = Vec::new();
    // A change can show the next one: with TLS 1.3 open, the library is still too old.
    for round in 1.. {
        let mut fixes = server.report().fixes;
        if is_too_old && fixes.iter().all(|fix| fix.title.contains(NO_POST_QUANTUM)) {
            let say = &fixes.first().expect("post-quantum").change.say;
            assert!(say.contains("only with Postfix 3.10"), "{case}: {say}");
            drop(server);
            server = Server::start(folder, product, DEBIAN, &lines);
            is_too_old = false;
            continue;
        }
        fixes.retain(|fix| !is_too_old || !fix.title.contains(NO_POST_QUANTUM));
        if fixes.is_empty() {
            assert!(round > 1, "{case}: nothing is wrong");
            break;
        }
        assert!(round < 5, "{case}: {fixes:#?}");
        let before = lines.clone();
        let mut commands: Vec<&String> = Vec::new();
        for fix in &fixes {
            println!("{product}, {system}: {}", fix.title);
            let (steps, is_command) = steps_for(name, product, fix);
            match is_command {
                // The way of a system is a command, and what follows it.
                true => commands.extend(&steps.lines),
                false => lines = changed(&lines, steps),
            }
            commands.extend(&steps.then);
            done.push(steps.clone());
        }
        if lines == before && commands.is_empty() {
            // Only a new version repairs it.
            assert_eq!(system, OLD_DEBIAN, "{case}: {fixes:#?}");
            drop(server);
            server = Server::start(folder, product, DEBIAN, &lines);
            continue;
        }
        write(folder, product, &lines);
        let mut ran: Vec<&String> = Vec::new();
        for command in commands {
            if !ran.contains(&command) {
                server.run(command);
                ran.push(command);
            }
        }
        if name == "Red Hat" {
            // "then restart the server"
            server.run("systemctl restart");
        }
    }
    done
}
