//! What to change in a file of settings: one change for each line.

use jiff::civil::date;

use crate::look::names;
use crate::model::{
    Answer, Fix, Judged, Kind, Place, Risk, Role, Source, Standing, State, Steps, When,
};
use crate::report::words;
use crate::rules::Rules;

const CADDY: &str = "https://github.com/caddyserver/caddy/releases/tag/v2.10.0";
const GO: &str = "https://go.dev/doc/go1.24#cryptotlspkgcryptotls";

const POLICIES: &str = "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html";

/// The changes for one file.
pub fn fixes(port: &Judged, rules: &Rules) -> Vec<Fix> {
    let program = port.seen.program.as_deref().unwrap_or("");
    let mut lines: Vec<usize> = port.answers.iter().map(|it| it.found.place.line).collect();
    lines.sort_unstable();
    lines.dedup();
    let fixes = lines.into_iter().filter_map(|line| {
        let answers: Vec<&Answer> = port
            .answers
            .iter()
            .filter(|it| it.found.place.line == line)
            .collect();
        fix(program, line, &answers, port, rules)
    });
    fixes.collect()
}

fn add(names: &mut Vec<String>, name: &str) {
    if !names.iter().any(|old| old == name) {
        names.push(name.to_owned());
    }
}

/// The name of SSH in "ssh-rsa in: HostKeyAlgorithms ssh-rsa".
fn ssh_name(answer: &Answer) -> &str {
    answer.found.written.split(' ').next().unwrap_or("")
}

fn fix(
    program: &str,
    line: usize,
    answers: &[&Answer],
    port: &Judged,
    rules: &Rules,
) -> Option<Fix> {
    let is_ssh = program == "OpenSSH";
    let has = |name: &str| answers.iter().any(|it| it.found.algorithm == name);
    let mut shown = Vec::new();
    let mut names = Vec::new();
    let mut short_key = None;
    let mut topic = "";
    let mut state = State::Fine;
    let mut source = None;
    for answer in answers.iter().filter(|it| it.state == State::Weak) {
        let found = &answer.found;
        let is_of_list = found.written.starts_with("TLS_");
        let phrase = match (found.role, found.algorithm.as_str()) {
            _ if is_ssh => ssh_name(answer).to_owned(),
            (Role::Protocol, name) => name.to_owned(),
            (Role::KeyExchange, name) => format!("the key exchange {name}"),
            (Role::Signature, "anonymous") => "a connection without a certificate".to_owned(),
            (Role::Signature, name) if name.starts_with("RSA-") => {
                short_key = Some(name.trim_start_matches("RSA-").to_owned());
                name.to_owned()
            }
            (_, "NULL") => "a connection without encryption".to_owned(),
            (_, "export") => "an export cipher".to_owned(),
            (_, name) => name.to_owned(),
        };
        add(&mut shown, &phrase);
        add(
            &mut names,
            if is_ssh {
                ssh_name(answer)
            } else {
                &found.algorithm
            },
        );
        if topic.is_empty() || topic == "groups" {
            topic = match found.role {
                Role::Protocol => "versions",
                Role::KeyExchange if !is_of_list => "groups",
                Role::Signature if !is_ssh && found.algorithm != "anonymous" => "keys",
                _ => "ciphers",
            };
        }
        if state != State::Weak {
            (state, source) = (State::Weak, answer.source.clone());
        }
    }
    let mut title = match shown.len() {
        0 => String::new(),
        1 if short_key.is_some() => {
            let bits = short_key.unwrap_or_default();
            format!("this line asks for an RSA key of {bits} bits")
        }
        count => {
            let are = if count == 1 { "is" } else { "are" };
            format!("{} {are} still accepted", words::a_few(&shown, 3))
        }
    };
    // Nothing else is left on this line: see `judge::concerns`.
    let is_stopped = |it: &&&Answer| it.state == State::Stops;
    let mut when = None;
    if title.is_empty()
        && let Some(stopped) = answers.iter().find(is_stopped)
    {
        let first = stopped.changes.iter().min_by_key(|change| change.when)?;
        for answer in answers {
            add(&mut names, ssh_name(answer));
        }
        topic = "stops";
        (state, source, when) = (State::Stops, stopped.source.clone(), Some(first.when));
        title = match first.when {
            When::Day(_) => format!("{} refuses all that this line allows", first.who),
            When::NextRelease => "it refuses all that this line allows".to_owned(),
        };
    }
    if title.is_empty() {
        let is_later = |it: &&&Answer| it.state == State::ReadableLater;
        if let Some(later) = answers.iter().find(is_later) {
            let exchanges = answers.iter().filter(|it| {
                it.found.role == Role::KeyExchange && it.found.standing != Standing::Offered
            });
            // A post-quantum name can be on the line, and come too late in it.
            let mut has_modern = false;
            for answer in exchanges {
                match answer.state {
                    State::Fine => has_modern = true,
                    _ => add(&mut names, &answer.found.algorithm),
                }
            }
            topic = "groups";
            (state, source) = (State::ReadableLater, later.source.clone());
            title = match has_modern {
                true => format!(
                    "this line puts {} before post-quantum",
                    later.found.algorithm
                ),
                false => format!(
                    "this line allows only {}: no post-quantum",
                    words::a_few(&names, 3)
                ),
            };
        } else if has("TLS 1.2") && !has("TLS 1.3") {
            let old = answers.iter().find(|it| it.found.algorithm == "TLS 1.2")?;
            add(&mut names, "TLS 1.2");
            topic = "tls13";
            (state, source) = (State::ReadableLater, old.source.clone());
            title = "without TLS 1.3, there is no post-quantum".to_owned();
        } else {
            return None;
        }
    }
    let written = answers.first().map_or("", |it| it.found.written.as_str());
    let (mut change, undo) = steps(program, topic, &names, written, port, rules);
    change.say = words::sentence(&change.say);
    Some(Fix {
        kind: Kind::ChangeLine,
        state,
        when,
        risk: Risk::Test,
        title,
        repairs: names,
        place: Place::file(&port.seen.place.host, line),
        holder: None,
        change,
        others: Vec::new(),
        undo: words::sentence(undo),
        source,
    })
}

fn of(say: &str, line: &str) -> Steps {
    Steps {
        say: say.to_owned(),
        lines: match line {
            "" => Vec::new(),
            line => vec![line.to_owned()],
        },
        ..Steps::default()
    }
}

/// The new line, and how to go back.
fn steps(
    program: &str,
    topic: &str,
    names: &[String],
    written: &str,
    port: &Judged,
    rules: &Rules,
) -> (Steps, &'static str) {
    let back = "put the old line back";
    let here = "instead of this line";
    let change = match program {
        _ if topic == "keys" => of("ask for 2048 bits or more, and make the key again", ""),
        "OpenSSH" => ssh(topic, names, written, &port.seen.place.host),
        "HAProxy" if written.starts_with("bind ") => of(
            match topic {
                "ciphers" => "on this bind line, write",
                "groups" => "on this bind line, write",
                _ => "on this bind line, instead of its versions, write",
            },
            match topic {
                "ciphers" => "ciphers ECDHE+AESGCM:ECDHE+CHACHA20",
                "groups" => "curves X25519MLKEM768:X25519:P-256:P-384",
                _ => "ssl-min-ver TLSv1.2",
            },
        ),
        "nginx" | "Apache" | "HAProxy" => {
            let mut found = crate::fix::recipe(rules, program, topic, names).unwrap_or_default();
            here.clone_into(&mut found.say);
            // Nothing uses the prime any more, and nginx does not start when it is too short.
            if topic == "ciphers" && program == "nginx" {
                found.say += ", and of ssl_dhparam if there is one";
            }
            found
        }
        "Caddy" => match topic {
            "versions" => of(here, "protocols tls1.2 tls1.3"),
            "groups" => Steps {
                source: source(CADDY),
                ..of(
                    "remove this line: Caddy 2.10 or later then puts post-quantum first",
                    "",
                )
            },
            _ => of("remove this line: the defaults of Caddy are enough", ""),
        },
        "OpenSSL" => match topic {
            "versions" => of(here, "MinProtocol = TLSv1.2"),
            "tls13" => of("remove this line", ""),
            "ciphers" => {
                // The level that the line asks for stays.
                let level = written.split("@SECLEVEL=").nth(1);
                let level = level.and_then(|rest| rest.chars().next());
                match level.filter(|level| ('0'..='5').contains(level)) {
                    Some(level) => of(
                        here,
                        &format!("CipherString = ECDHE+AESGCM:ECDHE+CHACHA20:@SECLEVEL={level}"),
                    ),
                    None => of(here, "CipherString = ECDHE+AESGCM:ECDHE+CHACHA20"),
                }
            }
            _ => of(here, "Groups = X25519MLKEM768:X25519:P-256:P-384"),
        },
        "Traefik" => match topic {
            // TOML writes it another way than YAML.
            "versions" if written.contains('=') => of(here, "minVersion = \"VersionTLS12\""),
            "versions" => of(here, "minVersion: VersionTLS12"),
            "ciphers" => of(&taken_out(written), ""),
            _ => Steps {
                source: source(GO),
                ..of(
                    "remove this list: Traefik then has the list of Go, with post-quantum first \
                     from Go 1.24",
                    "",
                )
            },
        },
        "Envoy" => match topic {
            "versions" => of(here, "tls_minimum_protocol_version: TLSv1_2"),
            "ciphers" => of(&taken_out(written), ""),
            _ => of(
                "put X25519MLKEM768 first in this list, if this version of Envoy knows it",
                "",
            ),
        },
        "Terraform" => of(
            &match topic {
                "tls13" => format!("choose a policy with TLS 1.3: {POLICIES}"),
                _ if written.starts_with("resource ") => format!(
                    "add an ssl_policy line with a policy without TLS 1.0 and 1.1: {POLICIES}"
                ),
                _ if written.starts_with("ssl_policy") => {
                    format!("choose a policy without TLS 1.0 and 1.1: {POLICIES}")
                }
                _ => "make TLS 1.2 the lowest version on this line".to_owned(),
            },
            "",
        ),
        "Java" => match topic {
            "versions" => of("add TLSv1 and TLSv1.1 to jdk.tls.disabledAlgorithms", ""),
            _ => of("put X25519MLKEM768 first, if this Java knows it", ""),
        },
        _ => match topic {
            "versions" => of("allow only TLS 1.2 and TLS 1.3 on this line", ""),
            "ciphers" => of("allow only ECDHE with AES-GCM or ChaCha20 on this line", ""),
            _ => of("allow TLS 1.3 on this line", ""),
        },
    };
    let undo = match written.starts_with("resource ") {
        true => "remove the new line",
        false => back,
    };
    let mut change = change;
    // A server that does not know a name of its line does not start.
    let asks = |name: &str| change.lines.iter().any(|line| line.contains(name));
    let needs = match () {
        () if asks("MLKEM") => Some("OpenSSL 3.5"),
        () if asks("mlkem768x25519") => Some("OpenSSH 9.9"),
        () => None,
    };
    if let Some(needs) = needs {
        change.say += &format!(", with {needs} or later (an older one does not start with it)");
    }
    (change, undo)
}

fn source(url: &str) -> Option<Source> {
    Some(Source {
        url: url.to_owned(),
        read: date(2026, 12, 29),
    })
}

/// "Take TLS_RSA_WITH_AES_128_CBC_SHA out of this list": the name is the one of the file.
fn taken_out(written: &str) -> String {
    let name = written.split(' ').next().unwrap_or("");
    let is_name = !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte));
    match is_name {
        true => format!("take {name} and the like out of this list"),
        false => "take these names out of this list".to_owned(),
    }
}

/// The keyword as OpenSSH writes it: nothing of the file goes into the new line as it is.
fn ssh_key(key: &str) -> Option<&'static str> {
    let keys = [
        "KexAlgorithms",
        "Ciphers",
        "MACs",
        "HostKeyAlgorithms",
        "PubkeyAcceptedAlgorithms",
        "PubkeyAcceptedKeyTypes",
        "CASignatureAlgorithms",
    ];
    keys.into_iter()
        .find(|known| known.eq_ignore_ascii_case(key))
}

fn ssh(topic: &str, names: &[String], written: &str, path: &str) -> Steps {
    let line = written.split_once(" in: ").map_or("", |(_, line)| line);
    let mut words = line.split([' ', '\t', '=']).filter(|word| !word.is_empty());
    let (key, value) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
    let key = ssh_key(key);
    // A line that was cut does not show its whole list.
    let is_whole = !line.ends_with('…') && words.next().is_none();
    let list: Vec<&str> = value.split(',').filter(|word| !word.is_empty()).collect();
    // Only names that ciphound knows go into the new line.
    let is_known = |word: &&str| {
        names::ssh_key_exchange(word)
            .or_else(|| names::ssh_host_key(word))
            .or_else(|| names::ssh_cipher(word))
            .or_else(|| names::ssh_mac(word))
            .is_some()
    };
    // Post-quantum goes first in a list that is only old: its names stay for the old servers.
    let is_out = |word: &&&str| topic != "stops" && names.iter().any(|name| name == *word);
    let left: Vec<&str> = list.iter().filter(|word| !is_out(word)).copied().collect();
    let is_first = ["groups", "stops"].contains(&topic);
    let can_write = is_whole && left.iter().all(is_known);
    // Weak names are taken out. Without one, the line only lacks post-quantum.
    let removes = left.len() < list.len();
    let defaults = "remove this line: the defaults of OpenSSH are enough";
    let here = "instead of this line";
    let mut change = match key {
        _ if value.starts_with(['+', '^']) => of(defaults, ""),
        Some(_) if removes && left.is_empty() && is_whole => of(defaults, ""),
        Some(key) if removes && can_write => of(here, &format!("{key} {}", left.join(","))),
        _ if removes => of(
            &format!("take {} out of this line", words::a_few(names, 3)),
            "",
        ),
        Some("KexAlgorithms") if is_first && can_write && !list.is_empty() => {
            let modern = "mlkem768x25519-sha256";
            let others: Vec<&str> = list
                .iter()
                .filter(|word| **word != modern)
                .copied()
                .collect();
            of(
                here,
                &format!("KexAlgorithms {modern},{}", others.join(",")),
            )
        }
        Some("KexAlgorithms") if is_first => of("put mlkem768x25519-sha256 first in this list", ""),
        _ if topic == "stops" => of(defaults, ""),
        _ => of("take the old names out of this line", ""),
    };
    if names::is_sshd(path) {
        change.then = vec![
            "sshd -t".to_owned(),
            "sshd -T | grep -iE '^(kexalgorithms|hostkeyalgorithms|ciphers|macs) '".to_owned(),
            "systemctl reload ssh || systemctl reload sshd".to_owned(),
        ];
    }
    change
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Origin, Seen, Service, Use};

    #[test]
    fn one_change_for_a_line_and_none_once_it_is_done() {
        let rules = Rules::load().expect("rules");
        let found = |versions: &[&str]| {
            let uses = versions.iter().map(|version| Use {
                algorithm: (*version).to_owned(),
                written: "ssl_protocols".to_owned(),
                role: Role::Protocol,
                place: Place::file("nginx.conf", 3),
                standing: Standing::Written,
                certificate: None,
            });
            let seen = Seen {
                origin: Origin::File,
                program: Some("nginx".to_owned()),
                holder: None,
                service: Service::Tls,
                place: Place::file("nginx.conf", 0),
                greeting: None,
                cuts_browsers: Vec::new(),
                prefers_old: Vec::new(),
                uses: uses.collect(),
                not_read: Vec::new(),
            };
            fixes(&crate::judge::judge(seen, &rules), &rules)
        };
        let before = found(&["TLS 1.0", "TLS 1.2"]);
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].title, "TLS 1.0 is still accepted");
        assert_eq!(before[0].change.lines, ["ssl_protocols TLSv1.2 TLSv1.3;"]);
        assert!(found(&["TLS 1.2", "TLS 1.3"]).is_empty());
    }
}
