//! What to change, how to undo it, and what waits for someone else.
//!
//! The lines and the commands come from `rules/products/`, never from a server.

use std::net::IpAddr;

use jiff::civil::Date;

use crate::judge::{LARGE_MESSAGE, TERRAPIN};
use crate::model::{
    Answer, Certificate, Event, Fix, Judged, Kind, Risk, Role, Seen, Service, Source, Standing,
    State, Steps, Subject, When,
};
use crate::report::words;
use crate::rules::{Product, ProductKind, Recipe, Rules, Version, matches, software};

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

const OLD_LINE: &str = "put the old line back";
const OLD_VERSION: &str = "go back to the old version";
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
    for port in ports {
        let addresses = addresses(port);
        for address in &addresses {
            let answers = of(port, *address);
            let drafts = match port.seen.service {
                Service::Tls => tls(&answers, port, *address, rules, day),
                Service::Ssh => ssh(&answers, rules),
            };
            for draft in drafts {
                let mut new = finish(draft, &port.seen, rules);
                new.place.address = *address;
                match fixes.iter_mut().find(|old| is_same(old, &new)) {
                    Some(old) => join(old, new),
                    None => fixes.push(new),
                }
            }
        }
    }
    // The worst first, then the nearest day. For the same ones, `tls` and `ssh` have an order.
    fixes.sort_by_key(|fix| (fix.state, fix.when));
    fixes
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
    let place = (&old.place.host, old.place.port) == (&new.place.host, new.place.port);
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
    };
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
    rules: &'a Rules,
) -> Vec<(&'a Product, &'a Recipe)> {
    let products: Vec<&Product> = match (product, service) {
        (Some(product), _) => vec![product],
        // Nothing in an answer shows which server it is.
        (None, Service::Tls) => {
            let of = |kind| {
                rules
                    .products
                    .iter()
                    .filter(move |product| product.kind == kind)
            };
            of(ProductKind::Library)
                .chain(of(ProductKind::Web))
                .collect()
        }
        (None, Service::Ssh) => Vec::new(),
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
    let recipes = recipes(&draft, version, product, seen.service, rules);
    let steps = |recipe: &Recipe| steps(recipe, &draft.names, version);
    let mut kind = draft.kind;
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
    }
    if let Some((owner, recipe)) = recipes.first() {
        let example = steps(recipe);
        // One of them is the example, and the others are in --all.
        change = match product.is_none() && owner.kind == ProductKind::Web {
            true => Steps {
                say: format!("{}. For {}, {}", draft.what, owner.name, example.say),
                ..example
            },
            false => example,
        };
        kind = recipe.kind.unwrap_or(kind);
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
    if kind == Kind::Wait {
        undo.clear();
    }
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
            _ => Risk::Test,
        },
        repairs: draft.names,
        place: seen.place.clone(),
        holder: product
            .filter(|_| kind == Kind::Wait)
            .map(|product| product.name.clone()),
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

/// What closes the site to its visitors first, then what they do not see.
fn tls(
    answers: &[&Answer],
    port: &Judged,
    address: Option<IpAddr>,
    rules: &Rules,
    day: Date,
) -> Vec<Draft> {
    let mut drafts = Vec::new();
    if port.seen.cuts_browsers
        && let Some(flaw) = rules.flaw(LARGE_MESSAGE)
    {
        drafts.push(Draft {
            goal: "a larger limit for the first message",
            source: Some(flaw.source.clone()),
            ..Draft::new(
                "large message",
                Kind::Upgrade,
                State::Weak,
                "something cuts the first message of a browser".to_owned(),
                "update the firewall or the load balancer in front of the site: it reads only \
                 the start of a message larger than 1500 bytes",
            )
        });
    }
    drafts.extend(versions(answers));
    drafts.extend(certificate(answers, day));
    drafts.extend(ciphers(answers));
    let mut doubts = port.seen.not_read.iter();
    let is_doubt =
        doubts.any(|doubt| doubt.what == Subject::PostQuantum && doubt.place.address == address);
    drafts.extend(post_quantum(answers, is_doubt, rules));
    drafts
}

fn versions(answers: &[&Answer]) -> Option<Draft> {
    let mut versions: Vec<&Answer> = answers.to_vec();
    versions.retain(|answer| answer.found.role == Role::Protocol);
    versions.sort_by_key(|answer| answer.found.algorithm.clone());
    let is_weak = |answer: &&Answer| answer.state == State::Weak;
    let weak = || versions.iter().copied().filter(is_weak);
    let names = names(weak());
    let shown = words::listed(&names);
    let (kind, title, what) = if versions.iter().all(is_weak) {
        let answer = if names.len() == 1 {
            "answers"
        } else {
            "answer"
        };
        (
            Kind::Upgrade,
            format!("only {shown} {answer}: browsers refuse it"),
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

/// The list of ciphers of TLS 1.2, with the key exchanges that it names.
fn ciphers(answers: &[&Answer]) -> Option<Draft> {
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
    for answer in &weak {
        let name = answer.found.algorithm.as_str();
        let phrase = match (answer.found.role, name) {
            (Role::Signature, _) => "a connection without a certificate".to_owned(),
            (_, "NULL") => "a connection without encryption".to_owned(),
            (_, "export") => "an export cipher".to_owned(),
            (Role::Encryption, _) => name.to_owned(),
            _ => format!("the key exchange {name}"),
        };
        if !suites.contains(&answer.found.written.as_str()) && !shown.contains(&phrase) {
            shown.push(phrase);
        }
        suites.push(&answer.found.written);
    }
    let title = format!(
        "{} {} still accepted",
        words::a_few(&shown, 3),
        is_are(shown.len())
    );
    let what = "for TLS 1.2, allow only ECDHE with AES-GCM or ChaCha20";
    Some(Draft {
        names: names(weak.iter().copied()),
        goal: "only ECDHE with AES-GCM or ChaCha20, for TLS 1.2",
        source: weak.first()?.source.clone(),
        ..Draft::new("ciphers", Kind::ChangeLine, State::Weak, title, what)
    })
}

/// "WE1, of Google Trust Services"
fn named(certificate: &Certificate) -> String {
    match certificate.owner.as_str() {
        "" => certificate.name.clone(),
        owner => format!("{}, of {owner}", certificate.name),
    }
}

/// The certificate of the site.
fn site<'a>(answers: &[&'a Answer]) -> Option<&'a Certificate> {
    let mut signatures = answers.iter().filter(|it| it.found.role == Role::Signature);
    signatures.find_map(|answer| answer.found.certificate.as_ref())
}

/// Is it time to renew? What is automatic is renewed long before its last days.
fn is_near(certificate: &Certificate, day: Date) -> bool {
    let days = |from: Date, to: Date| i64::from((to - from).get_days());
    let (Some(begins), Some(ends)) = (certificate.begins, certificate.ends) else {
        return false;
    };
    days(day, ends) < (days(begins, ends) / 5).min(21)
}

/// One new certificate repairs all that is wrong with this one.
fn certificate(answers: &[&Answer], day: Date) -> Option<Draft> {
    let site = site(answers)?;
    let ends = site.ends?;
    let mut titles: Vec<String> = Vec::new();
    let mut found: Vec<(State, Option<When>, Option<Source>)> = Vec::new();
    let mut wrong: Vec<&Answer> = Vec::new();
    for answer in answers {
        let Some(certificate) = &answer.found.certificate else {
            continue;
        };
        let whose = match certificate == site {
            true => "the certificate".to_owned(),
            false => format!("the authority {}", certificate.name),
        };
        let name = &answer.found.algorithm;
        let is_key = answer.found.role == Role::Authority || name.starts_with("RSA");
        let when = answer.changes.iter().map(|change| change.when).min();
        let title = match answer.state {
            State::Weak if is_key => format!("{whose} has a key of {name}"),
            State::Weak => format!("{whose} is signed with {name}"),
            // A certificate that ends before never meets the refusal: a date is enough.
            State::Stops if when.is_some_and(|when| When::Day(ends) >= when) => {
                let first = answer.changes.iter().filter(|it| Some(it.when) == when);
                let who: Vec<&str> = first.map(|change| change.who.as_str()).collect();
                let refuse = if who.len() == 1 { "refuses" } else { "refuse" };
                format!(
                    "{whose} has a {name} key: {} {refuse} it",
                    words::listed(&who)
                )
            }
            _ => continue,
        };
        if !titles.contains(&title) {
            titles.push(title);
            found.push((answer.state, when, answer.source.clone()));
            wrong.push(answer);
        }
    }
    let mut what = "make a new one, from an authority whose keys are P-384 or RSA";
    if is_near(site, day) {
        titles.push("the certificate ends".to_owned());
        found.push((State::Stops, Some(When::Day(ends)), None));
        if wrong.is_empty() {
            what = "renew it. If that is automatic, find out why it did not run";
        }
    }
    let (state, when, source) = found
        .into_iter()
        .min_by_key(|(state, when, _)| (*state, *when))?;
    Some(Draft {
        when,
        names: names(wrong.into_iter()),
        goal: "a certificate from an authority whose keys are P-384 or RSA",
        source,
        ..Draft::new("authority", Kind::Renew, state, titles.join("; "), what)
    })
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

// --- the days ------------------------------------------------------------------------------------

/// What happens next, and that no fix already says.
pub fn events(ports: &[Judged], day: Date) -> Vec<Event> {
    let mut events: Vec<Event> = Vec::new();
    let mut add = |event: Event| {
        let same = |old: &Event| (old.day, &old.what) == (event.day, &event.what);
        if !events.iter().any(same) {
            events.push(event);
        }
    };
    for port in ports {
        for address in addresses(port) {
            let answers = of(port, address);
            let Some((site, ends)) = site(&answers).and_then(|site| Some((site, site.ends?)))
            else {
                continue;
            };
            if !is_near(site, day) {
                add(Event {
                    day: ends,
                    what: "The certificate ends".to_owned(),
                    more: String::new(),
                    sources: Vec::new(),
                });
            }
            for answer in answers {
                refusals(answer, ends).into_iter().for_each(&mut add);
            }
        }
    }
    events.sort_by_key(|event| event.day);
    events
}

/// The refusals of an authority that come after the end of the certificate: the next one matters.
fn refusals(answer: &Answer, ends: Date) -> Vec<Event> {
    let (Some(certificate), State::Stops) = (&answer.found.certificate, answer.state) else {
        return Vec::new();
    };
    let mut days: Vec<Date> = Vec::new();
    for change in &answer.changes {
        if let When::Day(on) = change.when
            && on > ends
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
                "{} {refuse} a site with a {} {kind}",
                words::listed(&who),
                answer.found.algorithm
            ),
            more: format!(
                "Today it has one: {}. Look again after {}",
                named(certificate),
                words::day(ends)
            ),
            sources,
        }
    };
    days.into_iter().map(event).collect()
}

/// The doubts that can hide something to change. The others are only in --all.
pub fn matters(subject: Subject) -> bool {
    !matches!(
        subject,
        Subject::Port | Subject::Ipv6 | Subject::Authority | Subject::RsaSize
    )
}
