//! What ciphound does with every file of a folder: it is read, or the report says that it is not.
//!
//! Each project here is made in a new folder, with invented names. For each mistake of the past there
//! are several ways to make it: the rule has to be right, and not only the case that was reported.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use ciphound::fix;
use ciphound::model::{Report, State};
use ciphound::net::Network;
use ciphound::report::words;
use ciphound::rules::Rules;
use jiff::civil::date;

const WEAK: &str = "server { ssl_protocols TLSv1; }\n";
const GOOD: &str = "http { ssl_protocols TLSv1.2 TLSv1.3; }\n";

/// A new folder, that goes away at the end.
struct Project(PathBuf);

impl Project {
    fn new(files: &[(&str, &str)]) -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let count = COUNT.fetch_add(1, Ordering::Relaxed);
        let name = format!("ciphound-walk-{}-{count}", std::process::id());
        let project = Self(std::env::temp_dir().join(name));
        fs::create_dir_all(&project.0).expect("a folder");
        for (name, text) in files {
            project.write(name, text.as_bytes());
        }
        project
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().expect("a folder")).expect("a folder");
        fs::write(path, bytes).expect("a file");
    }

    fn link(&self, name: &str, target: &str) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().expect("a folder")).expect("a folder");
        symlink(target, path).expect("a link");
    }

    fn report(&self) -> Report {
        self.report_of("")
    }

    fn report_of(&self, name: &str) -> Report {
        let path = match name {
            "" => self.0.clone(),
            name => self.0.join(name),
        };
        look(&path)
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn look(path: &Path) -> Report {
    let rules = Rules::load().expect("rules");
    let place = path.to_string_lossy();
    let today = date(2026, 12, 30);
    ciphound::report(Some(&place), &rules, &Network::default(), today).expect("a report")
}

/// "a.conf: TLS 1.0", for each weak use.
fn weak(report: &Report) -> Vec<String> {
    let answers = report.ports.iter().flat_map(|port| &port.answers);
    let weak = answers.filter(|answer| answer.state == State::Weak);
    let found = weak.map(|it| format!("{}: {}", it.found.place.host, it.found.algorithm));
    found.collect()
}

/// The doubts that count.
fn doubts(report: &Report) -> Vec<String> {
    let doubts = report.ports.iter().flat_map(|port| &port.seen.not_read);
    let doubts = doubts.filter(|doubt| fix::matters(doubt.what));
    doubts
        .map(|doubt| format!("{}: {}", doubt.place.host, doubt.reason))
        .collect()
}

fn is_green(report: &Report) -> bool {
    let (state, words) = words::verdict(report);
    state == Some(State::Fine) || words == "no cryptography found"
}

#[test]
fn a_site_of_nginx_is_read_whatever_its_name() {
    for name in [
        "nginx/sites-available/shop.example.com",
        "nginx/sites-available/shop",
        "etc/shop.example.io",
        "conf/shop.conf.template",
        "conf/nginx.conf.j2",
        "nginx/snippets/tls.inc",
        "old/shop.example.com.bak",
    ] {
        let project = Project::new(&[("nginx/nginx.conf", GOOD), (name, WEAK)]);
        let report = project.report();
        assert_eq!(weak(&report), [format!("{name}: TLS 1.0")], "{name}");
        assert_eq!(doubts(&report), [] as [String; 0], "{name}");
    }
}

#[test]
fn a_link_is_read_where_it_leads_or_is_a_doubt() {
    // In the same folder: once, where the file is.
    let project = Project::new(&[("nginx/sites-available/shop.example.com", WEAK)]);
    project.link(
        "nginx/sites-enabled/shop.example.com",
        "../sites-available/shop.example.com",
    );
    let report = project.report();
    assert_eq!(weak(&report).len(), 1);
    assert_eq!(doubts(&report), [] as [String; 0]);

    // Outside, to a file, to a folder, or to nothing.
    let other = Project::new(&[("shop.example.com", WEAK)]);
    for target in ["shop.example.com", "", "missing"] {
        let project = Project::new(&[("nginx/nginx.conf", GOOD)]);
        let target = other.0.join(target);
        project.link("nginx/sites-enabled", &target.to_string_lossy());
        let report = project.report();
        assert_eq!(weak(&report), [] as [String; 0]);
        let doubts = doubts(&report);
        assert_eq!(doubts.len(), 1, "{doubts:?}");
        assert!(
            doubts[0].contains("is a link that leaves the folder"),
            "{doubts:?}"
        );
        assert!(!is_green(&report));
    }
}

#[test]
fn what_a_file_includes_is_read_or_is_a_doubt() {
    for (files, expected) in [
        // The path of the server, and the one of the project.
        (
            vec![
                (
                    "nginx/nginx.conf",
                    "http {\n  include /etc/nginx/conf.d/*.conf;\n}\n",
                ),
                ("nginx/conf.d/a.conf", GOOD),
            ],
            None,
        ),
        (
            vec![("nginx.conf", "http {\n  include /srv/sites/*.conf;\n}\n")],
            Some("it includes /srv/sites/*.conf"),
        ),
        (
            vec![("nginx.conf", "server {\n  include snippets/tls.conf;\n}\n")],
            Some("it includes snippets/tls.conf"),
        ),
        (
            vec![(
                "httpd/a.conf",
                "SSLProtocol TLSv1.3\nInclude conf/extra/ssl.conf\n",
            )],
            Some("it includes conf/extra/ssl.conf"),
        ),
        (
            vec![("ssh/sshd_config", "Include /etc/ssh/more.d/*.conf\n")],
            Some("it includes /etc/ssh/more.d/*.conf"),
        ),
        (
            vec![("Caddyfile", "import /srv/sites/*\nexample.com {\n}\n")],
            Some("it includes /srv/sites/*"),
        ),
        // What every nginx comes with says nothing about TLS.
        (
            vec![(
                "nginx.conf",
                "http {\n  include mime.types;\n  server {\n  }\n}\n",
            )],
            None,
        ),
    ] {
        let report = Project::new(&files).report();
        let doubts = doubts(&report);
        match expected {
            Some(expected) => {
                assert_eq!(doubts.len(), 1, "{files:?}: {doubts:?}");
                assert!(doubts[0].contains(expected), "{files:?}: {doubts:?}");
                assert!(!is_green(&report), "{files:?}");
            }
            None => assert_eq!(doubts, [] as [String; 0], "{files:?}"),
        }
    }
    // A file alone: what it includes was not looked at, even next to it.
    let project = Project::new(&[
        ("nginx.conf", "http {\n  include conf.d/*.conf;\n}\n"),
        ("conf.d/a.conf", WEAK),
    ]);
    let doubts = doubts(&project.report_of("nginx.conf"));
    assert!(
        doubts[0].contains("ciphound only read this file"),
        "{doubts:?}"
    );
}

#[test]
fn a_file_that_nobody_reads_is_a_doubt_when_it_names_cryptography() {
    for (name, text, expected) in [
        ("App.vue", "<script>createHash('md5')</script>\n", "Vue"),
        ("run.sh", "openssl req -newkey rsa:1024\n", "shell scripts"),
        (
            "bin/run",
            "#!/bin/sh\nopenssl genrsa 1024\n",
            "shell scripts",
        ),
        ("a.lua", "ssl.newcontext({ protocol = 'tlsv1' })\n", "Lua"),
        ("Dockerfile", "RUN openssl genrsa 1024\n", "Dockerfiles"),
        (
            "api.dockerfile",
            "ENV NODE_TLS_REJECT_UNAUTHORIZED=0\n",
            "Dockerfiles",
        ),
        ("A.java", "import javax.crypto.Cipher;\n", "Java"),
        ("a.php", "mcrypt_encrypt(MCRYPT_DES, $k, $m);\n", "PHP"),
        (
            "app.properties",
            "server.ssl.protocol=TLSv1\n",
            "this kind of file",
        ),
        ("app.ini", "tls_min = 1.0\n", "this kind of file"),
        (
            "app.json",
            "{\"minTlsVersion\": \"1.0\"}\n",
            "this kind of file",
        ),
        (
            "package.json",
            "{\"start\": \"node --openssl-legacy-provider a.js\"}",
            "this kind of file",
        ),
        (
            "cbom.json",
            "{\"bomFormat\": \"CycloneDX\", \"components\": []}",
            "a CBOM in a folder",
        ),
    ] {
        let report = Project::new(&[(name, text)]).report();
        let doubts = doubts(&report);
        assert_eq!(doubts.len(), 1, "{name}: {doubts:?}");
        assert!(
            doubts[0].contains("ciphound does not read"),
            "{name}: {doubts:?}"
        );
        assert!(doubts[0].contains(expected), "{name}: {doubts:?}");
        assert!(!is_green(&report), "{name}");
    }
    for (name, text) in [
        ("a.lua", "print('hello')\n"),
        ("Dockerfile", "FROM debian:13\n"),
        ("README.md", "It used RC4 and TLS 1.0.\n"),
        (
            "LICENSE-APACHE",
            "You must include a copy of the notices.\n",
        ),
        ("app.yaml", "name: shop\nreplicas: 3\n"),
        ("data.json", "{\"message\": \"thistle, classList\"}\n"),
    ] {
        let report = Project::new(&[(name, text)]).report();
        assert_eq!(doubts(&report), [] as [String; 0], "{name}");
        assert_eq!(report.read, 1, "{name}");
        assert_eq!(words::verdict(&report).1, "no cryptography found", "{name}");
    }
}

#[test]
fn a_file_that_cannot_be_read_whole_is_a_doubt() {
    let large = |start: &str| [start, &"x = 1\n".repeat(200_000)].concat();
    for (name, bytes, expected) in [
        (
            "nginx.conf",
            large(WEAK).into_bytes(),
            Some("larger than 1 MB"),
        ),
        (
            "web/app.js",
            large("tls.connect()\n").into_bytes(),
            Some("larger than 1 MB"),
        ),
        (
            "keys.jks",
            b"\xfe\xed\xfe\xed\0\0\0\x02".to_vec(),
            Some("a store of keys"),
        ),
        // A picture of 2 MB, a long text for people, and data without a word of cryptography.
        ("photo.png", vec![0; 2 << 20], None),
        ("NOTES.md", large("RC4\n").into_bytes(), None),
        ("people.csv", large("").into_bytes(), None),
    ] {
        let project = Project::new(&[]);
        project.write(name, &bytes);
        let doubts = doubts(&project.report());
        match expected {
            Some(expected) => {
                assert_eq!(doubts.len(), 1, "{name}: {doubts:?}");
                assert!(doubts[0].contains(expected), "{name}: {doubts:?}");
            }
            None => assert_eq!(doubts, [] as [String; 0], "{name}"),
        }
    }
}

#[test]
fn a_folder_of_tests_is_read_apart() {
    // These are places where the project runs.
    for name in [
        "k8s/overlays/test/nginx.conf",
        "environments/test/nginx.conf",
        "ansible/inventories/test/nginx.conf",
    ] {
        let report = Project::new(&[(name, WEAK)]).report();
        assert_eq!(weak(&report), [format!("{name}: TLS 1.0")]);
        assert_eq!(report.test_files, 0, "{name}");
    }
    let next_to_prod = Project::new(&[("test/nginx.conf", WEAK), ("prod/nginx.conf", GOOD)]);
    assert_eq!(weak(&next_to_prod.report()).len(), 1);

    // These are tests: said, and not counted.
    for name in [
        "tests/nginx.conf",
        "src/testdata/nginx.conf",
        "app/__tests__/nginx.conf",
    ] {
        let report = Project::new(&[(name, WEAK), ("a.md", "")]).report();
        assert_eq!(weak(&report), [] as [String; 0], "{name}");
        assert_eq!((report.test_files, report.fixes.len()), (1, 0), "{name}");
        let (label, text) = report.notes.last().expect("a note");
        assert_eq!(label, "Tests");
        assert!(
            text.contains("not counted") && text.contains("TLS 1.0"),
            "{text}"
        );
    }
    // Asked for by its name, it is a folder as the others.
    let project = Project::new(&[("tests/nginx.conf", WEAK)]);
    assert_eq!(weak(&project.report_of("tests")).len(), 1);
}

#[test]
fn a_folder_that_a_tool_made_is_named() {
    let vendor = [
        ("vendor/lib/a.go", "package a\nimport \"crypto/rc4\"\n"),
        ("vendor/nginx.conf", WEAK),
    ];
    // In git: its settings count, and its code is a doubt.
    let report = Project::new(&vendor).report();
    assert_eq!(weak(&report), ["vendor/nginx.conf: TLS 1.0"]);
    let found = doubts(&report);
    assert!(found[0].contains("the code of others"), "{found:?}");

    // Out of git: it is not a part of the project, and the note says so.
    let project = Project::new(&vendor);
    project.write(".gitignore", b"/vendor/\n");
    let report = project.report();
    assert_eq!(weak(&report), [] as [String; 0]);
    assert!(
        report
            .notes
            .iter()
            .any(|(label, text)| label == "Skipped" && text.contains("vendor"))
    );
}

#[test]
fn a_person_can_leave_files_out() {
    let project = Project::new(&[
        ("old/nginx.conf", WEAK),
        (
            "lab/a.pem.txt",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ),
        ("nginx.conf", GOOD),
        (
            ".ciphoundignore",
            "# Kept for the history\nold/\n*.pem.txt\n",
        ),
    ]);
    let report = project.report();
    assert_eq!(weak(&report), [] as [String; 0]);
    assert_eq!(doubts(&report), [] as [String; 0]);
    let skipped = report.notes.iter().find(|(label, _)| label == "Skipped");
    let (_, text) = skipped.expect("a note");
    assert_eq!(text, "2 files and folders of .ciphoundignore");
}

// --- the certificates ----------------------------------------------------------------------------

/// OpenSSL makes them: no certificate of anybody is in the tests.
fn openssl(folder: &Path, words: &str) {
    let done = Command::new("openssl")
        .args(words.split_whitespace())
        .current_dir(folder)
        .output()
        .expect("openssl");
    let said = String::from_utf8_lossy(&done.stderr);
    assert!(done.status.success(), "openssl {words}: {said}");
}

#[test]
fn a_certificate_is_judged_in_every_form() {
    let project = Project::new(&[]);
    let new = "req -x509 -newkey rsa:1024 -nodes -subj /CN=x.example -days 90 -keyout k.key";
    openssl(&project.0, &format!("{new} -out c.pem"));
    let pem = fs::read_to_string(project.0.join("c.pem")).expect("a certificate");
    openssl(&project.0, "x509 -in c.pem -outform der -out c.der");
    let der = fs::read(project.0.join("c.der")).expect("a certificate");
    let trusted = pem.replace("CERTIFICATE-----", "TRUSTED CERTIFICATE-----");
    for (name, bytes) in [
        ("c.pem", pem.clone().into_bytes()),
        ("c.crt", der.clone()),
        ("c.der", der.clone()),
        ("certificate", der.clone()),
        ("trusted.pem", trusted.into_bytes()),
        ("all.txt", format!("About it:\n{pem}").into_bytes()),
        ("windows.cer", pem.replace('\n', "\r\n").into_bytes()),
    ] {
        let project = Project::new(&[]);
        project.write(name, &bytes);
        let report = project.report();
        assert_eq!(weak(&report), [format!("{name}: RSA-1024")], "{name}");
        assert_eq!(report.fixes.len(), 1, "{name}");
    }
}

#[test]
fn a_short_key_is_weak_without_its_certificate() {
    let project = Project::new(&[]);
    openssl(&project.0, "genrsa -out private.key 1024");
    openssl(&project.0, "rsa -in private.key -pubout -out public.pem");
    openssl(&project.0, "dhparam -dsaparam -out dh.pem 1024");
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "rsa", "-b", "1024", "-N", "", "-C", "me", "-f"])
        .arg(project.0.join("id"))
        .output()
        .expect("ssh-keygen");
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let public = fs::read_to_string(project.0.join("id.pub")).expect("a key");
    project.write(
        "home/.ssh/authorized_keys",
        format!("no-pty {public}").as_bytes(),
    );
    project.write("known_hosts", format!("host.example {public}").as_bytes());
    let mut found = weak(&project.report());
    found.sort();
    assert_eq!(
        found,
        [
            "dh.pem: DH-1024",
            "home/.ssh/authorized_keys: RSA-1024",
            "id.pub: RSA-1024",
            "known_hosts: RSA-1024",
            "public.pem: RSA-1024",
        ]
    );
}
