//! Real servers that run on this machine for a second, for `record.rs` and `products.rs`.

use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use std::{env, fs, thread};

/// Which keys, and which days.
#[derive(Debug, Clone, Copy)]
pub struct Chain {
    /// The root is in the list of public authorities, for the test.
    pub is_public: bool,
    /// The server does not send the one in the middle.
    pub is_forgotten: bool,
    /// None when the certificate signs itself.
    pub root: Option<&'static str>,
    pub middle: Option<&'static str>,
    pub site: &'static str,
    pub hash: &'static str,
    pub begins: &'static str,
    pub ends: &'static str,
}

/// A chain as most sites of today have.
pub const GOOD: Chain = Chain {
    is_public: true,
    is_forgotten: false,
    root: Some("P-384"),
    middle: Some("P-384"),
    site: "P-256",
    hash: "sha256",
    begins: "20261201",
    ends: "20270226",
};

/// A folder for keys and settings, that goes away at the end.
pub struct Folder(PathBuf);

/// A server that stops with the test.
pub struct Running(Child);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Folder {
    pub fn new(name: &str) -> Self {
        let folder = env::temp_dir().join(format!("ciphound-{name}-{}", std::process::id()));
        fs::create_dir_all(&folder).expect("a folder");
        Self(folder.canonicalize().expect("a folder"))
    }

    pub fn path(&self) -> String {
        self.0.display().to_string()
    }

    pub fn write(&self, name: &str, text: &str) {
        fs::write(self.0.join(name), text).expect(name);
    }

    pub fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).expect(name)
    }

    /// The options are words: none of them holds a space, and '' is an empty one.
    fn command(&self, program: &str, options: &str) -> Command {
        let options = options.split_whitespace();
        let mut command = Command::new(program);
        command
            .args(options.map(|word| word.trim_matches('\'')))
            .current_dir(&self.0)
            .env("OPENSSL_CONF", "/dev/null")
            .stdin(Stdio::null());
        command
    }

    /// Run a program there, and return what it says.
    pub fn run(&self, program: &str, options: &str) -> String {
        Self::done(self.command(program, options), program, options)
    }

    /// The same, with a last option that holds spaces.
    pub fn run_with(&self, program: &str, options: &str, last: &str) -> String {
        let mut command = self.command(program, options);
        command.arg(last);
        Self::done(command, program, &format!("{options} {last}"))
    }

    fn done(mut command: Command, program: &str, options: &str) -> String {
        let done = command.output().expect(program);
        let error = String::from_utf8_lossy(&done.stderr);
        assert!(done.status.success(), "{program} {options}: {error}");
        String::from_utf8_lossy(&done.stdout).into_owned()
    }

    /// Start a server there, and wait until its port opens.
    pub fn start(&self, program: &str, options: &str, port: u16) -> Running {
        let log = fs::File::create(self.0.join("log")).expect("a file");
        let mut command = self.command(program, options);
        command.stdout(log.try_clone().expect("a file")).stderr(log);
        let mut running = Running(command.spawn().expect(program));
        for _ in 0..200 {
            if TcpStream::connect(local(port)).is_ok() {
                return running;
            }
            if let Ok(Some(status)) = running.0.try_wait() {
                let log = String::from_utf8_lossy(&self.read("log")).into_owned();
                panic!("{program} {options} stopped, {status}: {log}");
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!("{program} {options} does not listen");
    }

    /// Make the keys and the certificates of a site: `root.pem`, `middle.pem`, `site.pem`,
    /// `site.key`, and `sent.pem` for what the server sends.
    pub fn certify(&self, chain: &Chain, host: &str) {
        let days = ("20150101", "20450101");
        let owner = "O = Invented Trust\nCN =";
        let authority = "basicConstraints = critical, CA:TRUE";
        let mut by = "";
        if let Some(key) = chain.root {
            let name = match chain.is_public {
                true => "Invented Root R1",
                false => "Private CA of a company",
            };
            let subject = format!("{owner} {name}");
            self.certificate("root", key, by, chain.hash, days, &subject, authority);
            by = "root";
        }
        if let Some(key) = chain.middle {
            let subject = format!("{owner} IT1");
            self.certificate("middle", key, by, chain.hash, days, &subject, authority);
            by = "middle";
        }
        // The written servers borrow its certificate, under other names.
        let mut names = format!("subjectAltName = DNS:{host}, DNS:*.example, DNS:*.edge.example");
        if chain.is_public {
            // The authorities of the public web write it when they have checked the name.
            names += "\ncertificatePolicies = 2.23.140.1.2.1";
        }
        let days = (chain.begins, chain.ends);
        let subject = format!("CN = {host}");
        self.certificate("site", chain.site, by, chain.hash, days, &subject, &names);
        let mut sent = self.read("site.pem");
        if chain.middle.is_some() && !chain.is_forgotten {
            sent.extend(self.read("middle.pem"));
        }
        fs::write(self.0.join("sent.pem"), sent).expect("a chain");
    }

    /// Signed by another one, or by itself.
    #[allow(clippy::too_many_arguments)]
    fn certificate(
        &self,
        name: &str,
        key: &str,
        by: &str,
        hash: &str,
        (begins, ends): (&str, &str),
        subject: &str,
        more: &str,
    ) {
        let settings = format!(
            "[req]\nprompt = no\ndistinguished_name = subject\nx509_extensions = more\n\
             [subject]\n{subject}\n[more]\n{more}\n"
        );
        self.write("req.cnf", &settings);
        let kind = match key.starts_with("rsa") {
            true => key.to_owned(),
            false => format!("ec -pkeyopt ec_paramgen_curve:{key}"),
        };
        let signer = match by {
            "" => String::new(),
            by => format!("-CA {by}.pem -CAkey {by}.key"),
        };
        let options = format!(
            "req -x509 -config req.cnf -noenc -newkey {kind} -keyout {name}.key -out {name}.pem \
             -{hash} -not_before {begins}000000Z -not_after {ends}000000Z {signer}"
        );
        self.run(&program("OPENSSL"), &options);
    }

    pub fn der(&self, name: &str) -> Vec<u8> {
        let options = format!("x509 -in {name}.pem -outform DER -out {name}.der");
        self.run(&program("OPENSSL"), &options);
        self.read(&format!("{name}.der"))
    }
}

/// Where a program is: a variable of the environment can say it.
pub fn program(name: &str) -> String {
    let usual = match name {
        "OPENSSL" => "/opt/homebrew/opt/openssl@3/bin/openssl",
        "LIBRESSL" => "/usr/bin/openssl",
        "SSHD" => "/opt/homebrew/sbin/sshd",
        other => panic!("{other}?"),
    };
    env::var(name).unwrap_or_else(|_| usual.to_owned())
}

pub fn local(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

pub fn free_port() -> u16 {
    let listener = TcpListener::bind(local(0)).expect("a port");
    listener.local_addr().expect("an address").port()
}
