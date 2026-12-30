//! What to change for a tool of this machine.

use jiff::civil::date;

use crate::model::{
    Answer, Fix, Judged, Kind, Risk, Role, Service, Source, Standing, State, Steps, When,
};
use crate::report::words;
use crate::rules::{Rules, software};

const SSH_PQ: &str = "https://www.openssh.org/pq.html";
const OPENSSL_GROUPS: &str = "https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/";
const POLICIES: &str = "https://docs.aws.amazon.com/linux/al2023/ug/crypto-policies-pq.html";
/// The same words for all of them: the screen says them once.
const APPLE: &str = "only an update of macOS changes its tools";
const NO_POST_QUANTUM: &str = " has no post-quantum";
const UPDATE_IT: &str =
    "update it, with the TLS library that it uses: OpenSSL has post-quantum from 3.5";
const UPDATE_THEM: &str =
    "update them, with the TLS library that they use: OpenSSL has post-quantum from 3.5";

/// "/usr/bin/git", "curl" and "openssl": the folder is said once.
pub fn short_names(paths: &[&str]) -> Vec<String> {
    let Some((first, others)) = paths.split_first() else {
        return Vec::new();
    };
    let folder = first.rsplit_once('/').map_or("", |(folder, _)| folder);
    let mut names = vec![(*first).to_owned()];
    for other in others {
        let short = other
            .strip_prefix(folder)
            .and_then(|name| name.strip_prefix('/'));
        let short = short.filter(|name| !folder.is_empty() && !name.contains('/'));
        names.push(short.unwrap_or(other).to_owned());
    }
    names
}

/// One change for several tools is one change to make: they share its title.
pub fn fold(fixes: Vec<Fix>) -> Vec<Fix> {
    let is_tool = |fix: &Fix| {
        fix.kind != Kind::Wait && fix.place.port == 0 && fix.title.starts_with(&fix.place.host)
    };
    let rest = |fix: &Fix| fix.title.get(fix.place.host.len()..).map(str::to_owned);
    let mut folded: Vec<(Fix, Vec<String>)> = Vec::new();
    for new in fixes {
        let same = folded.iter_mut().find(|(old, _)| {
            is_tool(old)
                && is_tool(&new)
                && rest(&new).is_some_and(|rest| rest.starts_with(NO_POST_QUANTUM))
                && rest(old) == rest(&new)
                && (old.kind, old.state, &old.change, &old.undo)
                    == (new.kind, new.state, &new.change, &new.undo)
        });
        match same {
            Some((old, paths)) => {
                paths.push(new.place.host.clone());
                for name in new.repairs {
                    if !old.repairs.contains(&name) {
                        old.repairs.push(name);
                    }
                }
            }
            None => {
                let path = new.place.host.clone();
                folded.push((new, vec![path]));
            }
        }
    }
    let finish = |(mut fix, paths): (Fix, Vec<String>)| {
        if paths.len() > 1 {
            let more = fix
                .title
                .get(fix.place.host.len() + NO_POST_QUANTUM.len()..)
                .unwrap_or("")
                .to_owned();
            let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
            let names = words::listed(&short_names(&paths));
            fix.title = format!("{names} have no post-quantum{more}");
            if fix.change.say == words::sentence(UPDATE_IT) {
                fix.change.say = words::sentence(UPDATE_THEM);
            }
        }
        fix
    };
    folded.into_iter().map(finish).collect()
}

/// The changes for one tool.
pub fn fixes(port: &Judged, rules: &Rules) -> Vec<Fix> {
    let first = port.answers.iter().find(|answer| {
        answer.found.role == Role::KeyExchange
            && answer.found.standing == Standing::Chosen
            && matches!(answer.state, State::ReadableLater | State::Stops)
    });
    let Some(first) = first else {
        return Vec::new();
    };
    let mut fixed = match port.seen.service {
        Service::Ssh => ssh(port, first, rules),
        _ => tls(port, first),
    };
    // All that it offers is refused from a day: that says more than what comes first.
    if let Some(change) = first.changes.iter().min_by_key(|change| change.when) {
        (fixed.state, fixed.when) = (State::Stops, Some(change.when));
        fixed.source = Some(change.source.clone());
        fixed.title = match change.when {
            When::Day(_) => format!(
                "{} refuses all that {} offers",
                change.who, fixed.place.host
            ),
            When::NextRelease => format!("it refuses all that {} offers", fixed.place.host),
        };
    }
    vec![fixed]
}

fn source(url: &str) -> Option<Source> {
    Some(Source {
        url: url.to_owned(),
        read: date(2026, 12, 29),
    })
}

fn fix(port: &Judged, kind: Kind, title: String, say: &str, url: &str) -> Fix {
    Fix {
        kind,
        state: State::ReadableLater,
        when: None,
        risk: Risk::Test,
        title,
        repairs: Vec::new(),
        place: port.seen.place.clone(),
        holder: None,
        change: Steps {
            say: words::sentence(say),
            source: source(url),
            ..Steps::default()
        },
        others: Vec::new(),
        undo: String::new(),
        source: source(url),
    }
}

/// macOS keeps the tools of `/usr/bin` for itself.
fn is_apple(path: &str) -> bool {
    cfg!(target_os = "macos") && path.starts_with("/usr/bin/")
}

fn wait(port: &Judged, title: String, url: &str) -> Fix {
    Fix {
        holder: Some("Apple".to_owned()),
        ..fix(port, Kind::Wait, title, APPLE, url)
    }
}

fn ssh(port: &Judged, first: &Answer, rules: &Rules) -> Fix {
    let path = &port.seen.place.host;
    let offers = |name: &str| {
        let mut uses = port.seen.uses.iter();
        uses.any(|found| found.standing != Standing::Written && found.written == name)
    };
    let mut lines = port.answers.iter();
    let line = lines.find(|answer| answer.found.standing == Standing::Written);
    let chosen = &first.found.algorithm;
    let modern = "mlkem768x25519-sha256";
    let older = "sntrup761x25519-sha512@openssh.com";
    // A line can take post-quantum out of the list: then the version says if `ssh` has it.
    let version = port
        .seen
        .greeting
        .as_deref()
        .and_then(software)
        .and_then(|text| {
            rules
                .products
                .iter()
                .find_map(|product| product.version(&format!("SSH-2.0-{text}")))
        });
    let name = if offers(modern) {
        Some(modern)
    } else if offers(older) {
        Some(older)
    } else {
        match version.filter(|_| line.is_some()) {
            Some(version) if version >= (9, 9) => Some(modern),
            Some(version) if version >= (9, 0) => Some(older),
            _ => None,
        }
    };
    let mut fixed = match name {
        Some(name) => {
            let title = format!("{path} chooses {chosen} before post-quantum");
            let mut fixed = fix(port, Kind::ChangeLine, title, "", SSH_PQ);
            fixed.change.say = "At the top of ~/.ssh/config".to_owned();
            fixed.change.lines = vec!["Host *".to_owned(), format!("  KexAlgorithms ^{name}")];
            fixed.undo = "Remove these two lines".to_owned();
            if let Some(line) = line {
                fixed.place = line.found.place.clone();
                // The line of the system stays: the file of the user is read first.
                fixed.change.say += ", which is read before this line";
            }
            fixed
        }
        None if is_apple(path) => wait(port, format!("{path} has no post-quantum"), SSH_PQ),
        None => {
            let title = format!("{path} has no post-quantum");
            let say = "update OpenSSH: 9.0 or later puts post-quantum first";
            let mut fixed = fix(port, Kind::Upgrade, title, say, SSH_PQ);
            fixed.undo = "Go back to the old version".to_owned();
            fixed
        }
    };
    fixed.repairs = vec![chosen.clone()];
    fixed
}

/// The name of the package of Homebrew: "python@3.13" for `python3`.
fn formula(path: &str, name: &str) -> String {
    let real = std::fs::canonicalize(path).unwrap_or_default();
    let mut parts = real.iter().map(|part| part.to_string_lossy());
    let found = parts
        .by_ref()
        .find(|part| part == "Cellar")
        .and_then(|_| parts.next());
    // It goes in a command.
    let is_plain = |text: &str| {
        !text.starts_with('-')
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "@.+-_".contains(c))
    };
    match found {
        Some(found) if is_plain(&found) => found.into_owned(),
        _ => name.to_owned(),
    }
}

fn is_red_hat() -> bool {
    cfg!(target_os = "linux") && std::path::Path::new("/etc/crypto-policies/config").exists()
}

fn tls(port: &Judged, first: &Answer) -> Fix {
    let path = &port.seen.place.host;
    let name = port.seen.program.as_deref().unwrap_or("openssl");
    let has_tls13 = port
        .seen
        .uses
        .iter()
        .any(|found| found.algorithm == "TLS 1.3");
    let more = if has_tls13 { "" } else { ", and no TLS 1.3" };
    let title = format!("{path}{NO_POST_QUANTUM}{more}");
    let is_brew = ["/opt/homebrew/", "/usr/local/Cellar", "/home/linuxbrew/"]
        .iter()
        .any(|folder| path.starts_with(folder));
    let mut fixed = if is_apple(path) {
        wait(port, title, OPENSSL_GROUPS)
    } else if is_brew {
        let say = "update it with Homebrew";
        let mut fixed = fix(port, Kind::Upgrade, title, say, OPENSSL_GROUPS);
        fixed.change.lines = vec![format!("brew upgrade {}", formula(path, name))];
        fixed.undo = "Go back to the old version".to_owned();
        fixed
    } else if is_red_hat() {
        let say = "turn on post-quantum for all programs";
        let mut fixed = fix(port, Kind::Upgrade, title, say, POLICIES);
        fixed.change.lines = vec!["update-crypto-policies --set DEFAULT:PQ".to_owned()];
        fixed.undo = "update-crypto-policies --set DEFAULT".to_owned();
        fixed
    } else {
        let mut fixed = fix(port, Kind::Upgrade, title, UPDATE_IT, OPENSSL_GROUPS);
        fixed.undo = "Go back to the old version".to_owned();
        fixed
    };
    fixed.repairs = vec![first.found.algorithm.clone()];
    fixed
}
