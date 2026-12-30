//! What to change, how to undo it, and what waits for someone else.
//!
//! The lines and the commands come from `rules/products/`, never from a server.

mod code;
mod file;
mod tool;

pub use tool::short_names;

use std::net::IpAddr;

use jiff::civil::Date;

use crate::clean;
use crate::judge::{LARGE_MESSAGE, NO_FINITE_FIELD, TERRAPIN};
use crate::look::{mail, names};
use crate::model::{
    Answer, Certificate, Event, Fix, Judged, Kind, NotRead, Origin, Risk, Role, Seen, Service,
    Source, Standing, State, Steps, Subject, Use, When,
};
use crate::report::words;
use crate::rules::{Only, Product, ProductKind, Recipe, Rules, Version, matches, software};

/// What a fix can be about. The recipes of `rules/products/` use the same words.
pub const TOPICS: [&str; 11] = [
    "versions",
    "ciphers",
    "groups",
    "upgrade",
    "tls13",
    "authority",
    "large message",
    "ssh lists",
    "ssh terrapin",
    "ssh stops",
    "ssh post-quantum",
];

/// In days. Three weeks before its end, a certificate that is renewed alone already was.
const SOON: i64 = 21;
const OLD_LINE: &str = "put the old line back";
const OLD_VALUE: &str = "put the old value back";
const OLD_VERSION: &str = "go back to the old version";
const BETTER_CIPHERS: &str = "only ECDHE with AES-GCM or ChaCha20, for TLS 1.2";
const ONLY_BETTER_CIPHERS: &str = "for TLS 1.2, allow only ECDHE with AES-GCM or ChaCha20";
const UPDATE_SSH: &str = "update the SSH server. With OpenSSH, 10.0 or later is enough";

/// A change, before anybody knows in which product.
struct Draft {
    topic: &'static str,
    kind: Kind,
    state: State,
    /// When it is refused, for `State::Stops`.
    when: Option<When>,
    title: String,
    /// What it repairs.
    names: Vec<String>,
    /// What to do on a server of your own.
    what: String,
    /// What to look for in the settings of a provider.
    goal: &'static str,
    source: Option<Source>,
}

impl Draft {
    fn new(topic: &'static str, kind: Kind, state: State, title: String, what: &str) -> Self {
        Self {
            topic,
            kind,
            state,
            when: None,
            title,
            names: Vec::new(),
            what: what.to_owned(),
            goal: "",
            source: None,
        }
    }
}

pub fn fixes(ports: &[Judged], rules: &Rules, day: Date) -> Vec<Fix> {
    let mut fixes: Vec<Fix> = Vec::new();
    let mut add = |new: Fix| match fixes.iter_mut().find(|old| is_same(old, &new)) {
        Some(old) => join(old, new),
        None => fixes.push(new),
    };
    for port in ports {
        // A tool and a file have their own changes: the line is known.
        let known = match (port.seen.origin, port.seen.program.as_deref()) {
            (Origin::File, Some("certificate")) => Some(certificate_of_file(port, rules, day)),
            (Origin::File, Some("SSH key" | "key")) => Some(keys_of_file(port)),
            (Origin::Server, _) => None,
            (Origin::Tool, _) => Some(tool::fixes(port, rules)),
            (Origin::File, Some(program)) if code::LANGUAGES.contains(&program) => {
                Some(code::fixes(port, rules))
            }
            (Origin::File, _) => Some(file::fixes(port, rules)),
            (Origin::Bom, _) => Some(certificates_of_bom(port, rules, day)),
        };
        if let Some(known) = known {
            known.into_iter().for_each(&mut add);
            continue;
        }
        let addresses = addresses(port);
        for address in &addresses {
            let answers = of(port, *address);
            let drafts = match port.seen.service {
                Service::Tls => tls(&answers, port, *address, rules, day),
                Service::Ssh => ssh(&answers, rules),
                Service::Other => Vec::new(),
            };
            let drafts = drafts.into_iter();
            let mut news: Vec<Fix> = drafts
                .map(|draft| finish(draft, &port.seen, rules))
                .collect();
            if port.seen.service == Service::Ssh {
                write_lists(&mut news, &answers);
            }
            for mut new in news {
                new.place.address = *address;
                if port.seen.service == Service::Ssh {
                    let others = new.others.iter_mut().map(|(_, steps)| steps);
                    let all = std::iter::once(&mut new.change).chain(others);
                    all.for_each(|steps| name_settings(steps, new.place.port));
                }
                add(new);
            }
        }
    }
    let mut fixes = tool::fold(fixes);
    // What closes the site now, the worst, then the nearest day. For the same ones, `tls` and `ssh`
    // have an order.
    let is_soon = |fix: &Fix| matches!(fix.when, Some(When::Day(on)) if days(day, on) <= SOON);
    fixes.sort_by_key(|fix| (!is_soon(fix), fix.state, fix.when));
    fixes
}

/// The chain of a certificate in a file has the change of the same chain on a server.
fn certificate_of_file(port: &Judged, rules: &Rules, day: Date) -> Vec<Fix> {
    // An authority alone is not the one of a site that we know: its refusal is only in the dates.
    let answers = port.answers.iter();
    let answers = answers.filter(|it| !is_only_authority(port) || it.state != State::Stops);
    let draft = certificate(&answers.collect::<Vec<_>>(), day);
    let fix = draft.map(|draft| finish(draft, &port.seen, rules));
    fix.into_iter().collect()
}

/// A file with an authority, and no site.
fn is_only_authority(port: &Judged) -> bool {
    let first = port.answers.first();
    port.seen.origin == Origin::File && first.is_some_and(|it| it.found.role == Role::Authority)
}

fn certificates_of_bom(port: &Judged, rules: &Rules, day: Date) -> Vec<Fix> {
    let fix = |answers: Vec<&Answer>| {
        let place = answers.first()?.found.place.clone();
        let fix = finish(certificate(&answers, day)?, &port.seen, rules);
        Some(Fix { place, ..fix })
    };
    chains_of_bom(port).into_iter().filter_map(fix).collect()
}

/// The answers of each site of a CBOM, with those of its authorities. The entries are apart: the
/// names of the certificates join them again.
fn chains_of_bom(port: &Judged) -> Vec<Vec<&Answer>> {
    let mut certificates: Vec<(&Certificate, bool)> = Vec::new();
    for found in port.answers.iter().map(|answer| &answer.found) {
        let Some(certificate) = &found.certificate else {
            continue;
        };
        let is_authority = found.role == Role::Authority;
        match certificates
            .iter_mut()
            .find(|(known, _)| *known == certificate)
        {
            Some((_, known)) => *known |= is_authority,
            None => certificates.push((certificate, is_authority)),
        }
    }
    let of = |certificate: &Certificate| -> Vec<&Answer> {
        let answers = port.answers.iter();
        let is_of = |it: &&Answer| it.found.certificate.as_ref() == Some(certificate);
        answers.filter(is_of).collect()
    };
    let chain = |site: &Certificate| {
        let mut answers = of(site);
        let mut used = vec![site];
        while let Some(last) = used.last().filter(|last| !last.is_root && used.len() < 8) {
            let is_next = |(other, is_authority): &&(&Certificate, bool)| {
                *is_authority
                    && !used.contains(other)
                    && (&other.name, &other.owner) == (&last.issuer, &last.issuer_owner)
            };
            let Some((next, _)) = certificates.iter().find(is_next) else {
                break;
            };
            answers.extend(of(next));
            used.push(next);
        }
        answers
    };
    let sites = certificates
        .iter()
        .filter(|(_, is_authority)| !is_authority);
    sites.map(|(site, _)| chain(site)).collect()
}

/// A key of SSH, a public key or a prime of Diffie-Hellman that is too short.
fn keys_of_file(port: &Judged) -> Vec<Fix> {
    let weak = port.answers.iter().filter(|it| it.state == State::Weak);
    let fix = |answer: &Answer| {
        let name = &answer.found.algorithm;
        let is_ssh = port.seen.service == Service::Ssh;
        let (title, say, lines, undo) = match name.strip_prefix("DH-") {
            Some(bits) => (
                format!("this prime of Diffie-Hellman has only {bits} bits"),
                "remove the line that names this file: ECDHE does not need it. Or make another one",
                vec!["openssl dhparam -out NEW-FILE 2048".to_owned()],
                "name the old file again",
            ),
            None => (
                format!("{} {name} key", words::a_or_an(name)),
                match is_ssh {
                    true => "make a new key, add it everywhere this one is, then remove this one",
                    false => "make a new key: RSA with 2048 bits or more, or P-384",
                },
                match is_ssh {
                    true => vec!["ssh-keygen -t ed25519".to_owned()],
                    false => Vec::new(),
                },
                "keep the old key until the new one works everywhere",
            ),
        };
        Fix {
            kind: Kind::Renew,
            state: State::Weak,
            when: None,
            risk: Risk::Test,
            title,
            repairs: vec![name.clone()],
            place: answer.found.place.clone(),
            holder: None,
            change: Steps {
                say: words::sentence(say),
                lines,
                ..Steps::default()
            },
            others: Vec::new(),
            undo: words::sentence(undo),
            source: answer.source.clone(),
        }
    };
    weak.map(fix).collect()
}

fn days(from: Date, to: Date) -> i64 {
    i64::from((to - from).get_days())
}

/// The addresses that answered differently. There is only one when they are the same server.
pub fn addresses(port: &Judged) -> Vec<Option<IpAddr>> {
    let mut addresses = Vec::new();
    for answer in &port.answers {
        if !addresses.contains(&answer.found.place.address) {
            addresses.push(answer.found.place.address);
        }
    }
    addresses
}

fn of(port: &Judged, address: Option<IpAddr>) -> Vec<&Answer> {
    let answers = port.answers.iter();
    answers
        .filter(|answer| answer.found.place.address == address)
        .collect()
}

/// One change can repair many things: a new version, the policy of a load balancer.
fn is_same(old: &Fix, new: &Fix) -> bool {
    let place = (&old.place.host, old.place.port, old.place.line)
        == (&new.place.host, new.place.port, new.place.line);
    let is_known = old.kind != Kind::Wait || old.title == new.title;
    place && is_known && (old.kind, &old.change) == (new.kind, &new.change)
}

fn join(old: &mut Fix, new: Fix) {
    if old.place.address != new.place.address {
        old.place.address = None;
    }
    if old.title != new.title {
        old.title = format!("{}; {}", old.title, new.title);
    }
    for name in new.repairs {
        if !old.repairs.contains(&name) {
            old.repairs.push(name);
        }
    }
    if new.state < old.state {
        (old.state, old.when, old.source) = (new.state, new.when, new.source);
    }
}

/// Who answers there, when a rule knows it: by its name, its address or its greeting.
pub fn product<'a>(seen: &Seen, rules: &'a Rules) -> Option<&'a Product> {
    let is_named = |product: &&Product| {
        let mut hosts = product.hosts.iter();
        hosts.any(|pattern| matches(pattern, &seen.place.host))
    };
    let is_there = |product: &&Product| match seen.service {
        Service::Tls => {
            let address = seen.place.address;
            address.is_some_and(|address| product.addresses.iter().any(|it| it.contains(address)))
        }
        Service::Ssh => {
            let software = seen.greeting.as_deref().and_then(software);
            let greeting = product.greeting.as_deref();
            matches!((greeting, software), (Some(greeting), Some(software)) if matches(greeting, software))
        }
        Service::Other => false,
    };
    // A file or a process names its program.
    if let Some(program) = &seen.program {
        let is_it = |product: &&Product| product.name.eq_ignore_ascii_case(program);
        if let Some(product) = rules.products.iter().find(is_it) {
            return Some(product);
        }
    }
    // The name of a file is not the name of a host.
    if seen.origin == Origin::File {
        return None;
    }
    let products = || rules.products.iter();
    products()
        .find(is_named)
        .or_else(|| products().find(is_there))
}

// --- from a draft to a fix -----------------------------------------------------------------------

/// The recipes that repair it, with their product. The usual way comes before the one of a system.
fn recipes<'a>(
    draft: &Draft,
    version: Option<Version>,
    product: Option<&'a Product>,
    service: Service,
    server: ProductKind,
    rules: &'a Rules,
) -> Vec<(&'a Product, &'a Recipe)> {
    let products: Vec<&Product> = match (product, service) {
        (Some(product), _) => vec![product],
        // Nothing in an answer shows which server it is, nor what asks for its certificates.
        (None, Service::Tls) => {
            let kinds = match (draft.topic, draft.names.is_empty()) {
                // It only has to be renewed.
                ("authority", true) => &[][..],
                ("authority", false) => &[ProductKind::Acme, server],
                // Postfix has a list of its own: a new library does not change it.
                _ if server == ProductKind::Smtp => &[server, ProductKind::Library],
                _ => &[ProductKind::Library, server],
            };
            let of = |kind: &ProductKind| {
                let kind = *kind;
                let products = rules.products.iter();
                products.filter(move |product| product.kind == kind)
            };
            kinds.iter().flat_map(of).collect()
        }
        (None, Service::Ssh | Service::Other) => Vec::new(),
    };
    let pairs = products.into_iter().flat_map(|product| {
        let recipes = product.recipes.iter().map(move |recipe| (product, recipe));
        recipes.filter(|(_, recipe)| recipe.is_for(draft.topic, version, &draft.names))
    });
    let mut pairs: Vec<_> = pairs.collect();
    pairs.sort_by_key(|(_, recipe)| recipe.system.is_some());
    pairs
}

fn finish(draft: Draft, seen: &Seen, rules: &Rules) -> Fix {
    let product = product(seen, rules);
    let version = product.and_then(|product| product.version(seen.greeting.as_deref()?));
    // The certificate of a file is made again in the same way as the one of a server.
    let service = match draft.topic {
        "authority" => Service::Tls,
        _ => seen.service,
    };
    let server = match seen.place.port {
        _ if !seen.is_mail() => ProductKind::Web,
        port if mail::is_smtp(port) => ProductKind::Smtp,
        _ => ProductKind::Imap,
    };
    let recipes = recipes(&draft, version, product, service, server, rules);
    let steps = |recipe: &Recipe| steps(recipe, &draft.names, version);
    let mut kind = draft.kind;
    let mut risk = Risk::Test;
    let mut undo = match draft.kind {
        Kind::ChangeLine => OLD_LINE,
        Kind::Upgrade => OLD_VERSION,
        Kind::Renew => "keep the old certificate and its key until the check is good",
        Kind::Wait => "",
    }
    .to_owned();
    let mut change = Steps {
        say: draft.what.clone(),
        ..Steps::default()
    };
    if let Some(product) = product.filter(|product| product.kind == ProductKind::Provider) {
        change.say = format!("in the settings of {}: {}", product.name, draft.goal);
        if draft.kind != Kind::Renew {
            OLD_VALUE.clone_into(&mut undo);
        }
    }
    if let Some((owner, recipe)) = recipes.first() {
        let example = steps(recipe);
        // One of them is the example, and the others are in --all.
        let guess = match owner.kind {
            _ if product.is_some() => None,
            ProductKind::Web | ProductKind::Smtp | ProductKind::Imap => Some("If it is"),
            ProductKind::Acme => Some("With"),
            _ => None,
        };
        change = match guess {
            Some(guess) => Steps {
                say: format!("{}. {guess} {}, {}", draft.what, owner.name, example.say),
                ..example
            },
            None => example,
        };
        kind = recipe.kind.unwrap_or(kind);
        risk = recipe.risk.unwrap_or(risk);
        if !recipe.undo.is_empty() {
            undo.clone_from(&recipe.undo);
        }
    }
    if product.is_some_and(|product| product.kind == ProductKind::Service) {
        kind = Kind::Wait;
        if recipes.is_empty() {
            change = Steps::default();
        }
    }
    // What an application brings with it has no settings of its own.
    let part_of = seen.holder.as_ref().filter(|_| product.is_none());
    if let Some(holder) = part_of {
        kind = Kind::Wait;
        change = Steps {
            say: format!("only an update of {holder} changes it"),
            ..Steps::default()
        };
    }
    if kind == Kind::Wait {
        undo.clear();
    }
    let recipes = match part_of {
        Some(_) => Vec::new(),
        None => recipes,
    };
    let others = recipes.iter().skip(1).map(|(owner, recipe)| {
        let name = recipe.system.as_ref().unwrap_or(&owner.name);
        let mut change = steps(recipe);
        change.say = words::sentence(&change.say);
        (name.clone(), change)
    });
    let others = others.collect();
    change.say = words::sentence(&change.say);
    Fix {
        kind,
        state: draft.state,
        when: draft.when,
        risk: match kind {
            Kind::Renew => Risk::Safe,
            _ => risk,
        },
        repairs: draft.names,
        place: seen.place.clone(),
        holder: match part_of {
            Some(holder) => Some(holder.clone()),
            None => product
                .filter(|_| kind == Kind::Wait)
                .map(|product| product.name.clone()),
        },
        others,
        change,
        undo: words::sentence(&undo),
        title: draft.title,
        source: draft.source,
    }
}

fn steps(recipe: &Recipe, names: &[String], version: Option<Version>) -> Steps {
    let lines = recipe.lines.iter();
    let lines = lines.filter(|line| names.iter().any(|name| line.repairs(name)));
    let lines: Vec<String> = lines.map(|line| line.text.clone()).collect();
    let (say, lines) = match (recipe.place.as_str(), recipe.say.as_str()) {
        ("", say) => (say, lines),
        (place, "") => (place, lines),
        // A page of settings, and the one to change there.
        (place, say) => (place, vec![say.to_owned()]),
    };
    let (major, minor) = version.unwrap_or_default();
    Steps {
        say: say.replace("{version}", &format!("{major}.{minor}")),
        lines,
        then: recipe.then.clone(),
        source: Some(recipe.source.clone()),
    }
}

/// What the rules say to write for a topic, in a product that is known by its name: "nginx".
/// `names` is what has to be repaired.
pub fn recipe(rules: &Rules, product: &str, topic: &str, names: &[String]) -> Option<Steps> {
    let product = rules
        .products
        .iter()
        .find(|known| known.name.eq_ignore_ascii_case(product))?;
    let mut recipes = product.recipes.iter();
    let recipe = recipes.find(|recipe| {
        recipe.system.is_none() && recipe.topics.iter().any(|known| known == topic)
    })?;
    let mut found = steps(recipe, names, None);
    if recipe.lines.iter().all(|line| line.only.is_none()) {
        found.lines = recipe.lines.iter().map(|line| line.text.clone()).collect();
    }
    Some(found)
}

// --- the site ------------------------------------------------------------------------------------

/// Each name once.
fn names<'a>(answers: impl Iterator<Item = &'a Answer>) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for answer in answers {
        if !names.contains(&answer.found.algorithm) {
            names.push(answer.found.algorithm.clone());
        }
    }
    names
}

fn is_are(count: usize) -> &'static str {
    if count == 1 { "is" } else { "are" }
}

/// The browsers without the old Diffie-Hellman: those of `NO_FINITE_FIELD`, where each has its proof.
const NAMED: &str = "Chrome and Firefox";

/// Who cannot open it: it clearly refused what they offer, and accepts something else.
pub fn refused(port: &Judged, address: Option<IpAddr>) -> Option<&'static str> {
    let answers = of(port, address);
    let exchanges = || {
        let answers = answers.iter();
        answers.filter(|answer| answer.found.role == Role::KeyExchange)
    };
    let mut chosen = exchanges().filter(|answer| answer.found.standing == Standing::Chosen);
    let who = match chosen.next() {
        None => "browsers",
        // An old client got it. `look` then asked again without it, and got a clear no. A group of
        // TLS 1.3 that ciphound does not offer to a visitor leaves a doubt.
        Some(answer)
            if answer.found.written.starts_with("TLS_DHE_")
                && answers.iter().any(|it| it.found.algorithm == "TLS 1.2")
                && exchanges().all(|it| it.found.written.starts_with("TLS_")) =>
        {
            NAMED
        }
        Some(_) => return None,
    };
    let mut doubts = port.seen.not_read.iter();
    let is_doubt = doubts.any(|it| {
        matches!(it.what, Subject::Visit | Subject::Tls12) && it.place.address == address
    });
    // A program of mail can take what a browser refuses: nothing that we read says it.
    let is_site = port.seen.service == Service::Tls && !port.seen.is_mail();
    (is_site && !is_doubt).then_some(who)
}

/// Who asks a server for TLS.
pub fn visitor(port: &Judged) -> &'static str {
    match port.seen.is_mail() {
        true => "a client of today",
        false => "a browser",
    }
}

/// What closes the site to its visitors first, then what they do not see.
fn tls(
    answers: &[&Answer],
    port: &Judged,
    address: Option<IpAddr>,
    rules: &Rules,
    day: Date,
) -> Vec<Draft> {
    let mut drafts = Vec::new();
    let is_cut = port.seen.cuts_browsers.contains(&address);
    if is_cut && let Some(flaw) = rules.flaw(LARGE_MESSAGE) {
        drafts.push(Draft {
            goal: "a larger limit for the first message",
            source: Some(flaw.source.clone()),
            ..Draft::new(
                "large message",
                Kind::Upgrade,
                State::Weak,
                format!("something cuts the first message of {}", visitor(port)),
                "update the firewall or the load balancer in front of the server: it reads only \
                 the start of a message larger than 1500 bytes",
            )
        });
    }
    let versions = versions(answers, port.seen.is_mail());
    let is_old = versions.as_ref().is_some_and(|it| it.kind == Kind::Upgrade);
    let refused = refused(port, address);
    let mut ciphers = ciphers(answers, refused, rules);
    drafts.extend(ciphers.take_if(|_| refused.is_some()));
    drafts.extend(versions);
    drafts.extend(certificate(answers, day));
    drafts.extend(ciphers);
    drafts.extend(old_exchange(answers));
    // An old server needs its update first. And a client that has to send less cannot offer
    // post-quantum: the list of the server is good.
    if !is_old && !(is_cut && has_post_quantum(answers, rules)) {
        let is_it = |it: &NotRead| it.what == Subject::PostQuantum && it.place.address == address;
        let is_doubt = port.seen.not_read.iter().any(is_it);
        drafts.extend(post_quantum(answers, is_doubt, rules));
    }
    // There, a sender that finds nothing in common can send in clear.
    if port.seen.place.mail_port() == Some(mail::BETWEEN_SERVERS) {
        let is_less = |draft: &&mut Draft| ["versions", "ciphers"].contains(&draft.topic);
        for draft in drafts.iter_mut().filter(is_less) {
            draft.what += ". A sender that is too old can then come without TLS";
        }
    }
    drafts
}

fn versions(answers: &[&Answer], is_mail: bool) -> Option<Draft> {
    let mut versions: Vec<&Answer> = answers.to_vec();
    versions.retain(|answer| answer.found.role == Role::Protocol);
    versions.sort_by_key(|answer| answer.found.algorithm.clone());
    let is_weak = |answer: &&Answer| answer.state == State::Weak;
    let weak = || versions.iter().copied().filter(is_weak);
    let names = names(weak());
    let shown = words::listed(&names);
    let (kind, title, what) = if versions.iter().all(is_weak) {
        let (answer, it) = match names.len() {
            1 => ("answers", "it"),
            _ => ("answer", "them"),
        };
        (
            Kind::Upgrade,
            match is_mail {
                true => format!("only {shown} {answer}"),
                false => format!("only {shown} {answer}, and browsers refuse {it}"),
            },
            "update the server and its TLS library, then allow only TLS 1.2 and TLS 1.3",
        )
    } else {
        (
            Kind::ChangeLine,
            format!("{shown} {} still accepted", is_are(names.len())),
            "allow only TLS 1.2 and TLS 1.3",
        )
    };
    Some(Draft {
        source: weak().next()?.source.clone(),
        goal: "TLS 1.2 as the lowest version",
        names,
        ..Draft::new("versions", kind, State::Weak, title, what)
    })
}

/// The list of ciphers of TLS 1.2, with the key exchanges that it names. `refused`: who cannot open
/// the site, because nothing else is accepted.
fn ciphers(answers: &[&Answer], refused: Option<&str>, rules: &Rules) -> Option<Draft> {
    let is_in_list = |answer: &&Answer| {
        answer.state == State::Weak
            && answer.found.certificate.is_none()
            && answer.found.written.starts_with("TLS_")
    };
    let mut weak: Vec<&Answer> = answers.iter().copied().filter(is_in_list).collect();
    weak.sort_by_key(
        |answer| match (answer.found.role, answer.found.algorithm.as_str()) {
            (Role::Signature, _) => 0,
            (_, "NULL") => 1,
            (_, "export") => 2,
            (Role::Encryption, _) => 3,
            _ => 4,
        },
    );
    // One suite can have several things against it: the worst says enough.
    let mut suites: Vec<&str> = Vec::new();
    let mut shown: Vec<String> = Vec::new();
    let mut exchanges: Vec<&str> = Vec::new();
    for answer in &weak {
        let name = answer.found.algorithm.as_str();
        let is_new = !suites.contains(&answer.found.written.as_str());
        suites.push(&answer.found.written);
        let phrase = match (answer.found.role, name) {
            (Role::Signature, _) => "a connection without a certificate",
            (_, "NULL") => "a connection without encryption",
            (_, "export") => "an export cipher",
            (Role::Encryption, _) => name,
            _ => {
                if is_new && !exchanges.contains(&name) {
                    exchanges.push(name);
                }
                continue;
            }
        };
        if is_new && !shown.iter().any(|old| old == phrase) {
            shown.push(phrase.to_owned());
        }
    }
    let count = shown.len() + exchanges.len();
    match exchanges[..] {
        [] => {}
        [one] => shown.push(format!("the key exchange {one}")),
        _ => shown.push(format!("the key exchanges {}", words::listed(&exchanges))),
    }
    let (some, are) = (words::a_few(&shown, 3), is_are(count));
    let title = match (refused, count) {
        (None, _) => format!("{some} {are} still accepted"),
        (Some(who), 1) => format!("only {some} is accepted, and {who} refuse it"),
        (Some(who), _) => format!("only {some} are accepted, and {who} refuse them"),
    };
    // What closes the site needs its own proof.
    let proof = match refused {
        Some(NAMED) => rules.flaw(NO_FINITE_FIELD[0]),
        _ => None,
    };
    let same_suites =
        for_old_clients(answers).filter(|it| suites.contains(&it.found.written.as_str()));
    Some(Draft {
        names: names(weak.iter().copied().chain(same_suites)),
        goal: BETTER_CIPHERS,
        source: match proof {
            Some(flaw) => Some(flaw.source.clone()),
            None => weak.first()?.source.clone(),
        },
        ..Draft::new(
            "ciphers",
            Kind::ChangeLine,
            State::Weak,
            title,
            ONLY_BETTER_CIPHERS,
        )
    })
}

/// The old key exchanges, RSA and Diffie-Hellman, that `judge` does not call weak, because no browser
/// of today uses them here.
fn for_old_clients<'a>(answers: &[&'a Answer]) -> impl Iterator<Item = &'a Answer> {
    answers.iter().copied().filter(|answer| {
        answer.found.role == Role::KeyExchange
            && answer.found.standing != Standing::Chosen
            && answer.state == State::ReadableLater
    })
}

/// It has the change of the list of ciphers, so both are often one fix.
fn old_exchange(answers: &[&Answer]) -> Option<Draft> {
    // A suite with something weak goes with it.
    let is_weak = |suite: &str| {
        let mut others = answers.iter();
        others.any(|it| it.state == State::Weak && it.found.written == suite)
    };
    let old: Vec<&Answer> = for_old_clients(answers)
        .filter(|answer| !is_weak(&answer.found.written))
        .collect();
    let names = names(old.iter().copied());
    let exchange = match names.len() {
        1 => "key exchange",
        _ => "key exchanges",
    };
    let title = format!(
        "old clients can still use the {exchange} {}",
        words::listed(&names)
    );
    Some(Draft {
        names,
        goal: BETTER_CIPHERS,
        source: old.first()?.source.clone(),
        ..Draft::new(
            "ciphers",
            Kind::ChangeLine,
            State::ReadableLater,
            title,
            ONLY_BETTER_CIPHERS,
        )
    })
}

/// "WE1, of Google Trust Services"
fn named(certificate: &Certificate) -> String {
    match certificate.owner.as_str() {
        "" => certificate.name.clone(),
        // The dot of "Apple Inc." would meet the one of the sentence.
        owner => format!("{}, of {}", certificate.name, owner.trim_end_matches('.')),
    }
}

/// The certificate of the site, then its authorities.
fn certificates<'a>(answers: &[&'a Answer]) -> Vec<&'a Certificate> {
    let mut certificates: Vec<&Certificate> = Vec::new();
    for answer in answers {
        if let Some(certificate) = &answer.found.certificate
            && !certificates.contains(&certificate)
        {
            certificates.push(certificate);
        }
    }
    certificates
}

/// The certificate of the site.
pub fn site<'a>(answers: &[&'a Answer]) -> Option<&'a Certificate> {
    certificates(answers).first().copied()
}

/// Is it time to renew? What is automatic is renewed long before its last days.
fn is_near(certificate: &Certificate, day: Date) -> bool {
    match (certificate.begins, certificate.ends) {
        (_, Some(ends)) if ends < day => true,
        (Some(begins), Some(ends)) => days(day, ends) < (days(begins, ends) / 5).min(SOON),
        _ => false,
    }
}

/// Something against a certificate.
struct Wrong {
    state: State,
    when: Option<When>,
    title: String,
    source: Option<Source>,
}

/// One new certificate repairs all that is wrong with this one.
fn certificate(answers: &[&Answer], day: Date) -> Option<Draft> {
    let site = site(answers)?;
    let mut wrong: Vec<Wrong> = Vec::new();
    let mut refused: Vec<String> = Vec::new();
    let mut about: Vec<&Answer> = Vec::new();
    for certificate in certificates(answers) {
        let whose = match (certificate == site, certificate.is_root) {
            (true, _) => "certificate".to_owned(),
            (_, true) => format!("root {}", certificate.name),
            _ => format!("authority {}", certificate.name),
        };
        let is_of = |answer: &&&Answer| answer.found.certificate.as_ref() == Some(certificate);
        let weak = |answer: &&&Answer| is_of(answer) && answer.state == State::Weak;
        let weak: Vec<&Answer> = answers.iter().filter(weak).copied().collect();
        if let Some(first) = weak.first() {
            let phrases: Vec<String> = weak.iter().map(|answer| against(answer)).collect();
            wrong.push(Wrong {
                state: State::Weak,
                when: None,
                title: format!("the {whose} {}", words::listed(&phrases)),
                source: first.source.clone(),
            });
            about.extend(weak);
        }
        for answer in answers.iter().filter(is_of) {
            // A certificate that ends before never meets the refusal: a date is enough.
            let when = answer.changes.iter().map(|change| change.when).min();
            let is_met = |when| site.ends.is_none_or(|ends| When::Day(ends) >= when);
            if when.is_some_and(is_met) {
                refused.push(named(certificate));
                let first = answer.changes.iter().filter(|it| Some(it.when) == when);
                let who: Vec<&str> = first.map(|change| change.who.as_str()).collect();
                let refuse = if who.len() == 1 { "refuses" } else { "refuse" };
                let name = &answer.found.algorithm;
                wrong.push(Wrong {
                    state: State::Stops,
                    when,
                    title: format!(
                        "{} {refuse} the {name} key of its {whose}",
                        words::listed(&who)
                    ),
                    source: answer.source.clone(),
                });
                about.push(answer);
            }
        }
    }
    let is_new_key = about.iter().any(|answer| {
        answer.state == State::Weak && answer.found.certificate.as_ref() == Some(site)
    });
    let ended = site.ends.filter(|ends| *ends < day);
    let (what, goal) = match wrong.iter().map(|wrong| wrong.state).min() {
        Some(State::Weak) if is_new_key => (
            "make a new one: an RSA key of 2048 bits or more, signed with SHA-256".to_owned(),
            "a certificate with an RSA key of 2048 bits or more, signed with SHA-256",
        ),
        Some(State::Weak) => (
            "make a new one, from another authority".to_owned(),
            "a certificate from another authority",
        ),
        Some(_) => (
            format!(
                "make a new one, from an authority whose keys are P-384 or RSA{}",
                // The nearest one is what an authority calls "the issuer".
                refused
                    .first()
                    .map_or(String::new(), |name| format!(", and not from {name}"))
            ),
            "a certificate from an authority whose keys are P-384 or RSA",
        ),
        None => (
            match ended {
                Some(on) => format!(
                    "renew it: it ended on {}. If that is automatic, find out why it did not run",
                    words::day(on)
                ),
                None => "renew it. If that is automatic, find out why it did not run".to_owned(),
            },
            "a new certificate",
        ),
    };
    if let Some(ends) = site.ends.filter(|_| is_near(site, day)) {
        let (state, title) = match ended {
            Some(_) => (State::Weak, "the certificate ended"),
            None => (State::Stops, "the certificate ends"),
        };
        wrong.push(Wrong {
            state,
            when: Some(When::Day(ends)),
            title: title.to_owned(),
            source: None,
        });
    }
    // For the same state, a day comes first: it closes the site.
    wrong.sort_by_key(|wrong| (wrong.state, wrong.when.is_none(), wrong.when));
    let first = wrong.first()?;
    let titles = wrong.iter().map(|wrong| match wrong.when {
        // The date of the first one is in front of the title.
        Some(When::Day(on)) if wrong.when != first.when => {
            format!("on {}, {}", words::day(on), wrong.title)
        }
        _ => wrong.title.clone(),
    });
    let title = titles.collect::<Vec<String>>().join("; ");
    Some(Draft {
        when: first.when,
        names: names(about.into_iter()),
        goal,
        source: first.source.clone(),
        ..Draft::new("authority", Kind::Renew, first.state, title, &what)
    })
}

/// "has an RSA-1024 key", "is signed with SHA-1"
fn against(answer: &Answer) -> String {
    let name = &answer.found.algorithm;
    match name {
        hash if hash.starts_with("SHA") || hash.starts_with("MD") => {
            format!("is signed with {name}")
        }
        key if key.starts_with("RSA") => format!("has an {name} key"),
        _ => format!("has a {name} key"),
    }
}

/// `is_doubt`: nobody knows if this server can do post-quantum.
fn post_quantum(answers: &[&Answer], is_doubt: bool, rules: &Rules) -> Option<Draft> {
    let is_exchange = |answer: &&&Answer| answer.found.role == Role::KeyExchange;
    let exchanges = || answers.iter().filter(is_exchange);
    let mut chosen = exchanges().filter(|answer| answer.found.standing == Standing::Chosen);
    // One that is weak today has its own fix, and the next one would still not be post-quantum.
    let chosen =
        chosen.find(|answer| matches!(answer.state, State::ReadableLater | State::Weak))?;
    let name = &chosen.found.algorithm;
    // Only TLS 1.3 names its groups apart from its ciphers.
    let is_tls13 = |answer: &&Answer| {
        answer.found.algorithm == "TLS 1.3"
            || answer.found.role == Role::KeyExchange && !answer.found.written.starts_with("TLS_")
    };
    let (topic, kind, rest) = if has_post_quantum(answers, rules) {
        (
            "groups",
            Kind::ChangeLine,
            ", although it can do post-quantum",
        )
    } else if is_doubt {
        ("upgrade", Kind::Upgrade, ", and not post-quantum")
    } else if answers.iter().any(is_tls13) {
        ("upgrade", Kind::Upgrade, ", and has no post-quantum")
    } else {
        (
            "tls13",
            Kind::Upgrade,
            ". Without TLS 1.3, there is no post-quantum",
        )
    };
    let title = format!("TLS uses {name}{rest}");
    let what = "put X25519MLKEM768 first, or remove the line that lists the groups";
    Some(Draft {
        names: vec![name.clone()],
        goal: "TLS 1.3, with the key exchange X25519MLKEM768",
        source: rules.algorithm(name).map(|(known, _)| known.source.clone()),
        ..Draft::new(topic, kind, State::ReadableLater, title, what)
    })
}

fn has_post_quantum(answers: &[&Answer], rules: &Rules) -> bool {
    let mut exchanges = answers
        .iter()
        .filter(|it| it.found.role == Role::KeyExchange);
    exchanges.any(|answer| {
        let known = rules.algorithm(&answer.found.algorithm);
        known.is_some_and(|(known, _)| known.is_post_quantum)
    })
}

// --- SSH -----------------------------------------------------------------------------------------

fn ssh(answers: &[&Answer], rules: &Rules) -> Vec<Draft> {
    let first = |state: State| answers.iter().find(|answer| answer.state == state);
    if let Some(old) = first(State::Weak).filter(|answer| answer.found.role == Role::Protocol) {
        let title = "SSH only speaks its first version: nothing of today can connect".to_owned();
        return vec![Draft {
            names: vec![old.found.algorithm.clone()],
            source: old.source.clone(),
            ..Draft::new("ssh lists", Kind::Upgrade, State::Weak, title, UPDATE_SSH)
        }];
    }
    // "ssh-rsa" is the name to take out of a list, and not "SHA-1".
    let written = |is_it: &dyn Fn(&Answer) -> bool| {
        let mut names: Vec<String> = Vec::new();
        for answer in answers.iter().filter(|answer| is_it(answer)) {
            if !names.contains(&answer.found.written) {
                names.push(answer.found.written.clone());
            }
        }
        names
    };
    let mut drafts = Vec::new();
    let is_weak = |answer: &Answer| answer.state == State::Weak && answer.flaw.is_none();
    let weak = written(&is_weak);
    if !weak.is_empty() {
        // A list cannot be empty: then only another version helps.
        let is_all_weak = |role: &Role| {
            let offered = written(&|answer| answer.found.role == *role);
            !offered.is_empty() && offered.iter().all(|name| weak.contains(name))
        };
        let lists = [Role::KeyExchange, Role::Signature, Role::Encryption];
        let (kind, what) = match lists.iter().any(is_all_weak) {
            true => (Kind::Upgrade, UPDATE_SSH),
            false => (
                Kind::ChangeLine,
                "take these names out of its lists of algorithms",
            ),
        };
        let title = format!("SSH still offers {}", words::a_few(&weak, 3));
        let mut found = answers.iter().filter(|answer| is_weak(answer));
        drafts.push(Draft {
            source: found.find_map(|answer| answer.source.clone()),
            names: weak,
            ..Draft::new("ssh lists", kind, State::Weak, title, what)
        });
    }
    let open = written(&|answer| answer.flaw.as_deref() == Some(TERRAPIN));
    if !open.is_empty() {
        let title = "SSH is open to the Terrapin flaw".to_owned();
        drafts.push(Draft {
            names: open,
            source: rules.flaw(TERRAPIN).map(|flaw| flaw.source.clone()),
            ..Draft::new(
                "ssh terrapin",
                Kind::Upgrade,
                State::Weak,
                title,
                UPDATE_SSH,
            )
        });
    }
    if let Some(answer) = first(State::Stops) {
        let title = "SSH only has the old Diffie-Hellman, and the next ssh turns it off".to_owned();
        drafts.push(Draft {
            when: answer.changes.iter().map(|change| change.when).min(),
            names: written(&|answer| answer.state == State::Stops),
            source: answer.source.clone(),
            ..Draft::new("ssh stops", Kind::Upgrade, State::Stops, title, UPDATE_SSH)
        });
    } else if let Some(answer) = first(State::ReadableLater) {
        let rest = match has_post_quantum(answers, rules) {
            true => ": ssh does not know its post-quantum",
            false => ", and has no post-quantum",
        };
        let title = format!("SSH uses {}{rest}", answer.found.written);
        drafts.push(Draft {
            names: vec![answer.found.written.clone()],
            source: answer.source.clone(),
            ..Draft::new(
                "ssh post-quantum",
                Kind::Upgrade,
                State::ReadableLater,
                title,
                UPDATE_SSH,
            )
        });
    }
    drafts
}

/// "-" and "^" change the default list of OpenSSH: on a server with a shorter list of its own, the
/// line would bring all the defaults back. So the same change is made on the list that this server
/// offers, and written whole.
fn write_lists(fixes: &mut [Fix], answers: &[&Answer]) {
    let lines = fixes.iter().flat_map(|fix| &fix.change.lines);
    let first = lines.filter(|line| line.contains(" ^")).cloned();
    let first: Vec<String> = first.collect();
    for fix in fixes {
        write_list(&mut fix.change, &first, answers);
        for (_, other) in &mut fix.others {
            write_list(other, &first, answers);
        }
    }
}

/// Where the lines go. An SSH on another port can have settings of its own: written in those of port
/// 22, its lines would change another server, and could close it.
fn name_settings(steps: &mut Steps, port: u16) {
    let is_usual = port == 22;
    let (file, option) = match is_usual {
        true => ("/etc/ssh/sshd_config", ""),
        false => ("this file", " -f FILE"),
    };
    let is_of_file = steps.say.contains("{file}");
    steps.say = steps.say.replace("{file}", file);
    for command in &mut steps.then {
        *command = command.replace("{f}", option);
    }
    if is_usual || !is_of_file {
        return;
    }
    steps.say = format!(
        "This SSH is on port {port}, and can have settings of its own: \"ps ax | grep sshd\" shows \
         their file after -f. Without -f, it is /etc/ssh/sshd_config. {}",
        steps.say
    );
    // Its service has a name that nobody knows here.
    steps
        .then
        .retain(|command| !command.starts_with("systemctl"));
    steps.then.push(format!(
        "# then restart the SSH of port {port}, and not the one of port 22"
    ));
}

/// `first` holds the lines that put a name first. They also take the weak names out: two changes of
/// one list give the same line, and the last one that is pasted does not undo the other.
fn write_list(change: &mut Steps, first: &[String], answers: &[&Answer]) {
    let mut lines = Vec::new();
    let mut says = Vec::new();
    for line in &change.lines {
        let key = line.split(' ').next();
        let both = first.iter().find(|first| first.split(' ').next() == key);
        let both = both.and_then(|both| written_list(both, answers).ok());
        match both.map_or_else(|| written_list(line, answers), Ok) {
            Ok(line) => lines.push(line),
            Err(say) => says.push(say),
        }
    }
    change.lines = lines;
    if says.is_empty() {
        return;
    }
    let says = format!("In {{file}}, {}", says.join(", and "));
    change.say = match change.lines.is_empty() {
        true => says,
        false => format!(
            "{says}. Then, {}",
            change.say.replacen("At the top", "at the top", 1)
        ),
    };
}

/// The whole line, or what to do in words when ciphound cannot write it.
fn written_list(line: &str, answers: &[&Answer]) -> Result<String, String> {
    type Known = fn(&str) -> Option<names::Parts>;
    let same = || Ok(line.to_owned());
    let Some((key, value)) = line.split_once(' ') else {
        return same();
    };
    let (role, known): (Role, Known) = match key {
        "KexAlgorithms" => (Role::KeyExchange, names::ssh_key_exchange),
        "HostKeyAlgorithms" => (Role::Signature, names::ssh_host_key),
        "Ciphers" => (Role::Encryption, names::ssh_cipher),
        "MACs" => (Role::Hash, names::ssh_mac),
        _ => return same(),
    };
    let (removes, value) = match (value.strip_prefix('-'), value.strip_prefix('^')) {
        (Some(patterns), _) => (true, patterns),
        (_, Some(first)) => (false, first),
        _ => return same(),
    };
    let value: Vec<&str> = value.split(',').collect();
    // One name can be two uses, such as "ssh-rsa". Those of Kerberos have a setting of their own.
    let mut offered: Vec<&str> = Vec::new();
    for answer in answers.iter().filter(|answer| answer.found.role == role) {
        let name = answer.found.written.as_str();
        if !offered.contains(&name) && !name.starts_with("gss-") {
            offered.push(name);
        }
    }
    let is_weak = |name: &str| {
        let mut answers = answers.iter();
        answers.any(|it| it.found.written == name && it.state == State::Weak && it.flaw.is_none())
    };
    let is_out = |name: &str| match removes {
        true => value.iter().any(|pattern| matches(pattern, name)),
        // Another change takes these out: this one does not bring them back.
        false => value.contains(&name) || is_weak(name),
    };
    let (out, left): (Vec<&str>, Vec<&str>) = offered.into_iter().partition(|name| is_out(name));
    // The server wrote these names: only those that ciphound knows go into a line to paste.
    let can_write = |name: &&str| clean::is_algorithm(name) && known(name).is_some();
    if !left.iter().all(can_write) {
        return Err(match removes {
            true => {
                let out: Vec<&str> = out.into_iter().filter(can_write).collect();
                format!("take {} out of its {key} list", words::listed(&out))
            }
            false => format!("put {} first in its {key} list", words::listed(&value)),
        });
    }
    let list = match removes {
        true => left,
        false => [value, left].concat(),
    };
    match list.is_empty() {
        true => Err(format!(
            "remove its {key} line: the defaults of OpenSSH are enough"
        )),
        false => Ok(format!("{key} {}", list.join(","))),
    }
}

// --- the days ------------------------------------------------------------------------------------

/// What happens next, and that no fix already says.
pub fn events(ports: &[Judged], rules: &Rules, day: Date) -> Vec<Event> {
    let mut events: Vec<Event> = Vec::new();
    let mut add = |event: Event| {
        let same = |old: &Event| (old.day, &old.what) == (event.day, &event.what);
        if !events.iter().any(same) {
            events.push(event);
        }
    };
    for port in ports {
        for event in stopped_names(port, rules, day)
            .into_iter()
            .chain(of_clients(port))
        {
            add(event);
        }
        if is_only_authority(port) {
            for answer in &port.answers {
                refusals(answer, None).into_iter().for_each(&mut add);
            }
            continue;
        }
        let sites: Vec<(Option<IpAddr>, Vec<&Answer>)> = match port.seen.origin {
            Origin::Bom => chains_of_bom(port)
                .into_iter()
                .map(|it| (None, it))
                .collect(),
            _ => {
                let addresses = addresses(port).into_iter();
                addresses
                    .map(|address| (address, of(port, address)))
                    .collect()
            }
        };
        let is_one = sites.iter().all(|(_, it)| site(it) == site(&sites[0].1));
        for (address, answers) in sites {
            let Some((site, ends)) = site(&answers).and_then(|site| Some((site, site.ends?)))
            else {
                continue;
            };
            if !is_near(site, day) {
                let which = match address.filter(|_| !is_one) {
                    Some(address) => format!(" at {address}"),
                    None => String::new(),
                };
                add(Event {
                    day: ends,
                    what: format!("The certificate of {}{which} ends", site.name),
                    more: match port.seen.origin {
                        Origin::File => format!("It is in {}", port.seen.place),
                        _ => String::new(),
                    },
                    is_refusal: false,
                    sources: Vec::new(),
                });
            }
            for answer in &answers {
                refusals(answer, Some(ends)).into_iter().for_each(&mut add);
            }
            shorter(site, rules, day).into_iter().for_each(&mut add);
            last_signatures(site, &answers, rules, day)
                .into_iter()
                .for_each(&mut add);
        }
    }
    events.sort_by_key(|event| event.day);
    events
}

/// The names that a server says it will refuse, when it is this one that was asked: "GitHub".
fn stopped_names(port: &Judged, rules: &Rules, day: Date) -> Vec<Event> {
    let mut events: Vec<Event> = Vec::new();
    for stop in &rules.stops {
        let (Only::Host(host), When::Day(on)) = (&stop.only, stop.change.when) else {
            continue;
        };
        let is_it = port.seen.origin == Origin::Server
            && port.seen.service == Service::Ssh
            && on >= day
            && (port.seen.place.host == *host
                || port.seen.place.host.ends_with(&format!(".{host}")));
        let uses = port.answers.iter().map(|answer| &answer.found);
        let is_stopped = |found: &&Use| {
            found.role == stop.role
                && stop
                    .written
                    .iter()
                    .any(|name| matches(name, &found.written))
        };
        let Some(found) = uses.filter(|_| is_it).find(is_stopped) else {
            continue;
        };
        match events.iter_mut().find(|event| event.day == on) {
            Some(event) => event.what += &format!(" and {}", found.written),
            None => events.push(Event {
                day: on,
                what: format!("{} stops {}", stop.change.who, found.written),
                more: "A client that has nothing else cannot connect any more".to_owned(),
                is_refusal: false,
                sources: vec![stop.change.source.clone()],
            }),
        }
    }
    events
}

/// The day when a server refuses all that a client has for it. When nothing worse is on the line, its
/// change already has the day.
fn of_clients(port: &Judged) -> Vec<Event> {
    let is_client = matches!(port.seen.origin, Origin::File | Origin::Tool);
    let answers = port.answers.iter();
    let answers = answers
        .filter(|it| is_client && it.found.certificate.is_none() && it.state != State::Stops);
    let event = |answer: &Answer| {
        let change = answer.changes.first()?;
        let When::Day(on) = change.when else {
            return None;
        };
        let name = names::first_word(&answer.found.written);
        Some(Event {
            day: on,
            what: format!("{} refuses {name}", change.who),
            more: format!("{} allows nothing else for it", answer.found.place),
            is_refusal: true,
            sources: vec![change.source.clone()],
        })
    };
    answers.filter_map(event).collect()
}

/// The day after which no authority like the one of this certificate signs the next one.
fn last_signatures(
    site: &Certificate,
    answers: &[&Answer],
    rules: &Rules,
    day: Date,
) -> Vec<Event> {
    let authority = answers.iter().find(|answer| {
        let certificate = answer.found.certificate.as_ref();
        answer.found.role == Role::Authority
            && certificate.is_some_and(|it| it.public && it.name == site.issuer)
    });
    let Some(found) = authority.map(|answer| &answer.found) else {
        return Vec::new();
    };
    let signings = rules.signings.iter();
    let next = signings.filter(|it| it.from > day && it.algorithm == found.algorithm);
    next.map(|it| Event {
        day: it.from,
        what: format!(
            "{} forbids new certificates signed by a {} authority",
            it.who, it.algorithm
        ),
        more: format!("{} is one: a renewal needs another", site.issuer),
        is_refusal: false,
        sources: vec![it.source.clone()],
    })
    .collect()
}

/// The day when the next certificate has to be shorter than this one. A renewal by hand feels it.
fn shorter(site: &Certificate, rules: &Rules, day: Date) -> Vec<Event> {
    let (Some(begins), Some(ends), true) = (site.begins, site.ends, site.public) else {
        return Vec::new();
    };
    let lasts = days(begins, ends);
    let lifetimes = rules.lifetimes.iter();
    let next = lifetimes.filter(|it| it.from > day && it.days < lasts);
    next.map(|it| Event {
        day: it.from,
        what: format!("New certificates last {} days at most", it.days),
        more: format!(
            "The one of {} lasts {lasts} days. Make its renewal automatic",
            site.name
        ),
        is_refusal: false,
        sources: vec![it.source.clone()],
    })
    .collect()
}

/// The refusals of an authority that come after the end of the certificate: the next one matters.
/// Without a certificate, all of them.
fn refusals(answer: &Answer, ends: Option<Date>) -> Vec<Event> {
    let (Some(certificate), State::Stops) = (&answer.found.certificate, answer.state) else {
        return Vec::new();
    };
    let mut days: Vec<Date> = Vec::new();
    for change in &answer.changes {
        if let When::Day(on) = change.when
            && ends.is_none_or(|ends| on > ends)
            && !days.contains(&on)
        {
            days.push(on);
        }
    }
    let event = |on: Date| {
        let changes = answer.changes.iter().filter(|it| it.when == When::Day(on));
        let (who, sources): (Vec<String>, Vec<Source>) = changes
            .map(|change| (change.who.clone(), change.source.clone()))
            .unzip();
        let refuse = if who.len() == 1 { "refuses" } else { "refuse" };
        let kind = if certificate.is_root {
            "root"
        } else {
            "authority"
        };
        Event {
            day: on,
            what: format!(
                "{} {refuse} a {} with a {} {kind}",
                words::listed(&who),
                match answer.found.place.mail_port() {
                    Some(_) => "server",
                    None => "site",
                },
                answer.found.algorithm
            ),
            more: match ends {
                Some(ends) => format!(
                    "Today it has one: {}. Look again after {}",
                    named(certificate),
                    words::day(ends)
                ),
                None => format!("{} holds one: {}", answer.found.place, named(certificate)),
            },
            is_refusal: true,
            sources,
        }
    };
    days.into_iter().map(event).collect()
}

/// The doubts that can hide something to change. The others are only in --all.
pub fn matters(subject: Subject) -> bool {
    !matches!(
        subject,
        Subject::Port
            | Subject::Ipv6
            | Subject::PrivateAuthority
            | Subject::RsaSize
            | Subject::Named
    )
}
