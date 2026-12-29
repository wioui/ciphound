//! The answer as one HTML file that loads nothing.
//!
//! It has no script, and its style is inside: it can go to a customer as it is. Every text of the
//! report goes through `escape`, because servers, certificates and files write some of them.

use std::fmt::Write as _;

use jiff::civil::Date;

use crate::fix;
use crate::model::{
    Answer, Fix, Judged, Kind, NotRead, Origin, Report, Role, Service, Source, Standing, State,
    Steps, When,
};
use crate::report::words;
use crate::rules::{ProductKind, Rules};
use crate::{VERSION, clean};

/// The changes on the first page.
const FIXES: usize = 3;

const STYLE: &str = "\
:root{color-scheme:light dark;--text:#1b1b1f;--soft:#5c5c66;--line:#dcdce2;--back:#fff;\
--code:#f4f4f6;--link:#0b57d0;--weak:#b3261e;--stops:#8a5300;--later:#7a2f9e;--plan:#0b57d0;\
--fine:#146c2e}\
@media (prefers-color-scheme:dark){:root{--text:#e6e6ea;--soft:#a5a5b0;--line:#38383f;\
--back:#16161a;--code:#202027;--link:#8ab4f8;--weak:#ff8a80;--stops:#f5c26b;--later:#d7a1f0;\
--plan:#8ab4f8;--fine:#7bd88f}}\
*{box-sizing:border-box}\
body{margin:0 auto;max-width:52rem;padding:2rem 1.25rem;background:var(--back);color:var(--text);\
font:16px/1.55 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;overflow-wrap:anywhere}\
h1{font-size:1.6rem;margin:0}h2{font-size:1.15rem;margin:2.2rem 0 .6rem;padding-bottom:.3rem;\
border-bottom:1px solid var(--line)}h3{font-size:1rem;margin:0 0 .4rem}\
a{color:var(--link)}p{margin:.35rem 0}ul{margin:.35rem 0;padding-left:1.2rem}\
pre{background:var(--code);padding:.6rem .8rem;border-radius:4px;white-space:pre-wrap;\
font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;margin:.35rem 0}\
.soft{color:var(--soft);font-size:.9rem}\
.card{border:1px solid var(--line);border-radius:6px;padding:.9rem 1rem;margin:.8rem 0}\
dl{display:grid;grid-template-columns:7rem 1fr;gap:.25rem .8rem;margin:.5rem 0}\
dt{color:var(--soft)}dd{margin:0}\
.weak{color:var(--weak);font-weight:700}.stops{color:var(--stops);font-weight:700}\
.readable_later{color:var(--later);font-weight:700}.plan{color:var(--plan)}\
.cant_tell{font-weight:700}.fine{color:var(--fine)}\
@media (max-width:34rem){dl{grid-template-columns:1fr}dd{margin-bottom:.4rem}}\
@media print{body{max-width:none;padding:0;font-size:11pt}.card{break-inside:avoid}\
h2,h3{break-after:avoid}a{color:inherit}}";

pub fn render(report: &Report, rules: &Rules) -> String {
    let (waits, mine): (Vec<&Fix>, Vec<&Fix>) =
        report.fixes.iter().partition(|fix| fix.kind == Kind::Wait);
    let title = escape(&report.title);
    let mut page = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; \
         style-src 'unsafe-inline'\">\n\
         <title>{title}: cryptography</title>\n<style>{STYLE}</style>\n</head>\n<body>\n\
         <header>\n<h1>{title}</h1>\n<p>{}</p>\n<p class=\"soft\">Looked on {}.</p>\n</header>\n",
        headline(report, &mine, &waits),
        words::day(report.day)
    );
    to_change(&mut page, report, &mine);
    exposed(&mut page, report, rules, &waits);
    not_read(&mut page, report);
    dates(&mut page, report);
    if mine.len() > FIXES {
        page += "<h2 id=\"more\">More changes</h2>\n";
        for fix in mine.iter().skip(FIXES) {
            card(&mut page, report, fix);
        }
    }
    every_use(&mut page, report);
    profile(&mut page, report);
    let _ = write!(
        page,
        "<footer><p class=\"soft\">Rules of {}. ciphound {}. Looked on {}. It sees only a part of \
         what you have.</p></footer>\n</body>\n</html>\n",
        words::day(report.rules),
        escape(VERSION),
        words::day(report.day)
    );
    page
}

/// Text from outside, safe in an element and in an attribute.
fn escape(text: &str) -> String {
    // Invisible and text-direction characters could hide what a name really is.
    let text = clean::text(text, 2000);
    let mut safe = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => safe += "&amp;",
            '<' => safe += "&lt;",
            '>' => safe += "&gt;",
            '"' => safe += "&quot;",
            '\'' => safe += "&#39;",
            c => safe.push(c),
        }
    }
    // In the log of a job, GitHub obeys "##[...]" anywhere. A browser shows this as the same text.
    safe.replace("##[", "##&#91;")
}

/// Lines to paste keep their spaces.
fn code(lines: &[String]) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let lines: Vec<String> = lines
        .iter()
        .map(|line| {
            let indent: String = line.chars().take_while(|c| *c == ' ').collect();
            indent + &escape(line)
        })
        .collect();
    format!("<pre>{}</pre>\n", lines.join("\n"))
}

fn link(source: &Source) -> String {
    let read = words::day(source.read);
    let url = escape(&source.url);
    if !source.url.starts_with("https://") {
        return format!("{url} (read on {read})");
    }
    format!("<a href=\"{url}\" rel=\"noopener noreferrer\">{url}</a> (read on {read})")
}

fn word(state: State, words: &str) -> String {
    format!("<span class=\"{}\">{}</span>", state.key(), escape(words))
}

fn state_of(report: &Report, fix: &Fix) -> String {
    word(fix.state, &words::state(fix.state, fix.when, report.day))
}

fn doubts(report: &Report) -> impl Iterator<Item = &NotRead> {
    report.ports.iter().flat_map(|port| &port.seen.not_read)
}

fn headline(report: &Report, mine: &[&Fix], waits: &[&Fix]) -> String {
    let is_unknown = doubts(report).any(|doubt| fix::matters(doubt.what));
    match (mine.len(), waits.first(), words::worst(report)) {
        (0, Some(first), _) => state_of(report, first),
        (0, None, Some((state, words))) => word(state, &words),
        // A doubt is never shown as fine.
        (0, None, None) if is_unknown => word(State::CantTell, State::CantTell.word()),
        (0, None, None) => word(State::Fine, "nothing to change"),
        (count, ..) => format!("<strong>{}</strong>", words::plural(count, "change")),
    }
}

// --- the first page ------------------------------------------------------------------------------

fn to_change(page: &mut String, report: &Report, mine: &[&Fix]) {
    *page += "<h2>What to change</h2>\n";
    if mine.is_empty() {
        *page += "<p>Nothing that you can change was found. See what was not read, below.</p>\n";
    }
    for fix in mine.iter().take(FIXES) {
        card(page, report, fix);
    }
    if mine.len() > FIXES {
        let more = words::plural(mine.len() - FIXES, "more change");
        let _ = writeln!(page, "<p><a href=\"#more\">{more}</a></p>");
    }
}

fn row(label: &str, value: &str) -> String {
    format!("<dt>{}</dt><dd>{value}</dd>\n", escape(label))
}

fn steps(steps: &Steps) -> String {
    let mut text = format!("{}\n{}", escape(&steps.say), code(&steps.lines));
    if !steps.then.is_empty() {
        let _ = write!(text, "Then:{}", code(&steps.then));
    }
    if let Some(source) = &steps.source {
        let _ = write!(text, "<p class=\"soft\">{}</p>", link(source));
    }
    text
}

fn card(page: &mut String, report: &Report, fix: &Fix) {
    let _ = write!(
        page,
        "<section class=\"card\">\n<h3>{}: {}</h3>\n<dl>\n",
        state_of(report, fix),
        escape(&fix.title)
    );
    let mut ports = report.ports.iter();
    let port = ports.find(|port| port.seen.place.port == fix.place.port);
    let is_split = port.is_some_and(|port| fix::addresses(port).len() > 1);
    if let Some(address) = fix.place.address.filter(|_| is_split) {
        *page += &row("Where", &format!("only at {address}"));
    }
    if !fix.place.host.is_empty() {
        *page += &row("Where", &escape(&fix.place.to_string()));
    }
    *page += &row("Change", &steps(&fix.change));
    for (name, change) in &fix.others {
        *page += &row(name, &steps(change));
    }
    *page += &row("Undo", &escape(&fix.undo));
    *page += &row("Check", &code(&[words::check(&report.target)]));
    *page += &row("Risk", fix.risk.word());
    if let Some(source) = &fix.source {
        *page += &row("Why", &link(source));
    }
    if let Some(When::Day(day)) = fix.when {
        *page += &row(
            "Date",
            &calendar(report.day, day, &fix.title, &check_of(fix)),
        );
    }
    *page += "</dl>\n</section>\n";
}

fn check_of(fix: &Fix) -> String {
    match &fix.source {
        Some(source) => format!("{} {}", fix.title, source.url),
        None => fix.title.clone(),
    }
}

fn exposed(page: &mut String, report: &Report, rules: &Rules, waits: &[&Fix]) {
    *page += "<h2>What is exposed</h2>\n";
    for fix in waits {
        let _ = write!(
            page,
            "<section class=\"card\">\n<h3>{}: {}</h3>\n",
            state_of(report, fix),
            escape(&fix.title)
        );
        let holder = fix.holder.as_deref().unwrap_or("someone else");
        let _ = writeln!(
            page,
            "<p><strong>Waits for {}.</strong> {}</p>",
            escape(holder),
            escape(&fix.change.say)
        );
        if let Some(source) = &fix.source {
            let _ = writeln!(page, "<p class=\"soft\">{}</p>", link(source));
        }
        if let Some(When::Day(day)) = fix.when {
            let button = calendar(report.day, day, &fix.title, &check_of(fix));
            let _ = writeln!(page, "<p>{button}</p>");
        }
        *page += "</section>\n";
    }
    let mut facts = String::new();
    let uses = report.ports.iter().flat_map(|port| used(port, rules));
    for (at, text) in uses.enumerate() {
        facts += &row(if at == 0 { "Uses" } else { "" }, &escape(&text));
    }
    for (label, text) in &report.notes {
        facts += &row(label, &escape(text));
    }
    if !facts.is_empty() {
        let _ = write!(page, "<dl>\n{facts}</dl>\n");
    } else if waits.is_empty() {
        *page += "<p>See every use, below.</p>\n";
    }
}

/// The same sentences as in the terminal: what a visitor gets, at each address.
fn used(port: &Judged, rules: &Rules) -> Vec<String> {
    if port.seen.origin != Origin::Server || port.seen.service == Service::Other {
        return Vec::new();
    }
    let addresses = fix::addresses(port);
    let mut lines: Vec<String> = Vec::new();
    for address in &addresses {
        let answers = port.answers.iter();
        let answers: Vec<&Answer> = answers
            .filter(|answer| answer.found.place.address == *address)
            .collect();
        let chosen = |role: Role| {
            let mut answers = answers.iter();
            answers.find(|it| it.found.role == role && it.found.standing == Standing::Chosen)
        };
        let mut text = match (port.seen.service, chosen(Role::KeyExchange)) {
            (Service::Tls, Some(exchange)) => {
                let version = chosen(Role::Protocol).map_or("TLS", |it| &it.found.algorithm);
                let text = format!("{version} with {}", exchange.found.algorithm);
                match fix::refused(port, *address) {
                    Some(who) => format!("{text}, but {who} refuse it"),
                    None => text,
                }
            }
            (Service::Tls, None) => {
                let mut answers = answers.iter();
                let version = answers.find(|it| it.found.role == Role::Protocol);
                let version = version.map_or("TLS", |it| &it.found.algorithm);
                match fix::refused(port, *address) {
                    Some(_) => format!("{version}, but it refuses a browser of today"),
                    None => version.to_owned(),
                }
            }
            (Service::Ssh, Some(exchange)) => format!("SSH with {}", exchange.found.written),
            (Service::Ssh, None) => format!(
                "SSH, and {} {} cannot connect: they have nothing in common",
                rules.client.name, rules.client.version
            ),
            (Service::Other, _) => String::new(),
        };
        if port.seen.cuts_browsers.contains(address) {
            text += ", but only after a small first message";
        }
        if let Some(address) = address.filter(|_| addresses.len() > 1) {
            text += &format!(", at {address}");
        }
        lines.push(text);
        match fix::site(&answers) {
            Some(site) if site.is_root && !site.public => {
                lines.push("A certificate that signs itself: browsers do not trust it".to_owned());
            }
            Some(site) if site.has_wrong_name => {
                let name = &site.name;
                lines.push(format!(
                    "The certificate is for {name}: browsers refuse it here"
                ));
            }
            _ => {}
        }
    }
    let product = fix::product(&port.seen, rules);
    let provider = product.filter(|product| product.kind == ProductKind::Provider);
    if let (Some(provider), Some(last)) = (provider, lines.last_mut()) {
        *last += &format!(". This is {}'s answer, not your server's", provider.name);
    }
    lines
}

fn not_read(page: &mut String, report: &Report) {
    *page += "<h2>What was not read</h2>\n";
    if doubts(report).next().is_none() {
        *page += "<p>All that ciphound asked for was answered. It sees only a part of what you \
                  have.</p>\n";
        return;
    }
    *page += "<ul>\n";
    for doubt in doubts(report) {
        let _ = writeln!(
            page,
            "<li>{}: {}: {}<br><span class=\"soft\">{}</span></li>",
            word(State::CantTell, State::CantTell.word()),
            escape(&words::doubt(doubt, true)),
            escape(&doubt.reason),
            escape(&doubt.next)
        );
    }
    *page += "</ul>\n";
}

// --- the days ------------------------------------------------------------------------------------

fn dates(page: &mut String, report: &Report) {
    if report.events.is_empty() {
        return;
    }
    *page += "<h2>Next dates</h2>\n";
    for event in &report.events {
        let _ = writeln!(
            page,
            "<section class=\"card\">\n<h3>{}</h3>\n<p>{}. {}</p>",
            words::day(event.day),
            escape(&event.what),
            escape(&event.more)
        );
        for source in &event.sources {
            let _ = writeln!(page, "<p class=\"soft\">{}</p>", link(source));
        }
        let links = event.sources.iter().map(|source| source.url.as_str());
        let more = format!("{} {}", event.more, links.collect::<Vec<_>>().join(" "));
        let button = calendar(report.day, event.day, &event.what, &more);
        let _ = writeln!(page, "<p>{button}</p>\n</section>");
    }
}

/// A link that holds a whole calendar file, so it needs no script and no server.
fn calendar(today: Date, day: Date, summary: &str, description: &str) -> String {
    let stamp = |day: Date| format!("{:04}{:02}{:02}", day.year(), day.month(), day.day());
    // A new line in a text would be a new property of the event.
    let text = |value: &str| {
        clean::text(value, 600)
            .replace('\\', "\\\\")
            .replace(';', "\\;")
            .replace(',', "\\,")
    };
    // The same event keeps its name, so a calendar does not hold it twice.
    let id = summary.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, b| {
        (hash ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    });
    let lines = [
        "BEGIN:VCALENDAR".to_owned(),
        "VERSION:2.0".to_owned(),
        "PRODID:-//ciphound//EN".to_owned(),
        "BEGIN:VEVENT".to_owned(),
        format!("UID:{}-{id:016x}@ciphound", stamp(day)),
        format!("DTSTAMP:{}T000000Z", stamp(today)),
        format!("DTSTART;VALUE=DATE:{}", stamp(day)),
        format!("SUMMARY:{}", text(summary)),
        format!("DESCRIPTION:{}", text(description)),
        "END:VEVENT".to_owned(),
        "END:VCALENDAR".to_owned(),
    ];
    let lines: Vec<String> = lines.iter().map(|line| percent(line)).collect();
    format!(
        "<a download=\"ciphound.ics\" href=\"data:text/calendar;charset=utf-8,{}\">Add to my \
         calendar</a>",
        lines.join("%0D%0A")
    )
}

fn percent(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~:".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

// --- every use -----------------------------------------------------------------------------------

fn every_use(page: &mut String, report: &Report) {
    if report.ports.iter().all(|port| port.answers.is_empty()) {
        return;
    }
    *page += "<h2>Every use</h2>\n";
    for port in &report.ports {
        if port.answers.is_empty() {
            continue;
        }
        let mut title = match port.seen.service {
            Service::Other => port.seen.place.to_string(),
            service => format!("{}, {}", port.seen.place, service.word()),
        };
        if let Some(greeting) = &port.seen.greeting {
            title += &format!(", {greeting}");
        }
        let _ = writeln!(page, "<h3>{}</h3>", escape(&title));
        // Each name once, in its worst state.
        let mut shown: Vec<(Role, String)> = Vec::new();
        for state in State::ALL {
            let mut groups: Vec<(&Answer, Vec<String>)> = Vec::new();
            for answer in port.answers.iter().filter(|answer| answer.state == state) {
                let mut name = name_of(answer, port.seen.service);
                let key = (answer.found.role, name.clone());
                if shown.contains(&key) {
                    continue;
                }
                shown.push(key);
                if answer.found.standing == Standing::Chosen
                    && answer.found.role != Role::Protocol
                    && answer.found.certificate.is_none()
                {
                    name += " (chosen)";
                }
                let same = groups.iter_mut().find(|(first, _)| {
                    first.found.role == answer.found.role
                        && (&first.why, &first.flaw, &first.changes, &first.source)
                            == (&answer.why, &answer.flaw, &answer.changes, &answer.source)
                });
                match same {
                    Some((_, names)) => names.push(name),
                    None => groups.push((answer, vec![name])),
                }
            }
            for (answer, names) in groups {
                group(page, answer, &names);
            }
        }
    }
}

fn group(page: &mut String, answer: &Answer, names: &[String]) {
    let _ = write!(
        page,
        "<p>{}, {}: {}</p>\n<div class=\"soft\">",
        word(answer.state, answer.state.word()),
        answer.found.role.word(),
        escape(&names.join(", "))
    );
    if let Some(flaw) = &answer.flaw {
        let _ = write!(page, "<p>{}</p>", escape(flaw));
    }
    if !answer.why.is_empty() {
        let _ = write!(page, "<p>{}</p>", escape(&answer.why));
    }
    if answer.changes.is_empty()
        && let Some(source) = &answer.source
    {
        let _ = write!(page, "<p>{}</p>", link(source));
    }
    for change in &answer.changes {
        let when = match change.when {
            When::Day(on) => words::day(on),
            When::NextRelease => "its next release".to_owned(),
        };
        let _ = write!(
            page,
            "<p>{}, {when}: {}</p>",
            escape(&change.who),
            link(&change.source)
        );
    }
    *page += "</div>\n";
}

/// "P-256 of WE1", "ssh-rsa"
fn name_of(answer: &Answer, service: Service) -> String {
    let found = &answer.found;
    match (service, &found.certificate) {
        (Service::Ssh, _) if found.place.line == 0 => found.written.clone(),
        (_, None) if found.place.line > 0 => {
            format!("{}, line {}", found.algorithm, found.place.line)
        }
        (_, None) => found.algorithm.clone(),
        (_, Some(certificate)) => format!("{} of {}", found.algorithm, certificate.name),
    }
}

fn profile(page: &mut String, report: &Report) {
    let lines = crate::profile::lines(report);
    if lines.is_empty() {
        return;
    }
    *page += "<h2>Compared with named rules</h2>\n";
    for (label, text) in lines {
        let mut text = escape(&text);
        // The links of these lines come from the rules of the profile.
        for mismatch in &report.mismatches {
            let url = escape(&mismatch.source.url);
            let end = format!(". {url}");
            if url.starts_with("https://") && text.ends_with(&end) {
                text.truncate(text.len() - url.len());
                let _ = write!(
                    text,
                    "<a href=\"{url}\" rel=\"noopener noreferrer\">{url}</a> (read on {})",
                    words::day(mismatch.source.read)
                );
                break;
            }
        }
        let label = match label.as_str() {
            "" => String::new(),
            label => format!("<strong>{}</strong>: ", escape(label)),
        };
        let _ = writeln!(page, "<p>{label}{text}</p>");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::civil::date;

    #[test]
    fn text_from_outside_stays_text() {
        assert_eq!(
            escape("<a href=\"x\">'&\u{202e}"),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;"
        );
        let button = calendar(
            date(2026, 12, 29),
            date(2027, 3, 15),
            "a\r\nEND:X\"<",
            "b, c",
        );
        assert!(button.contains("DTSTART%3BVALUE%3DDATE:20270315"));
        assert!(button.contains("SUMMARY:a%20END:X%22%3C%0D%0A"));
        assert!(!button.contains("%0D%0AEND:X"));
    }

    #[test]
    fn a_page_loads_nothing_and_a_doubt_is_not_fine() {
        let report = Report {
            target: "a.example".to_owned(),
            title: "<script>".to_owned(),
            notes: Vec::new(),
            day: date(2026, 12, 29),
            rules: date(2026, 12, 29),
            ports: vec![Judged {
                seen: crate::model::Seen {
                    origin: Origin::Server,
                    program: None,
                    holder: None,
                    service: Service::Tls,
                    place: crate::model::Place::file("a.example", 0),
                    greeting: None,
                    cuts_browsers: Vec::new(),
                    prefers_old: Vec::new(),
                    uses: Vec::new(),
                    not_read: vec![NotRead {
                        place: crate::model::Place::file("a.example", 0),
                        what: crate::model::Subject::Visit,
                        reason: "cut".to_owned(),
                        next: "Try again.".to_owned(),
                    }],
                },
                answers: Vec::new(),
            }],
            fixes: Vec::new(),
            events: Vec::new(),
            profile: None,
            mismatches: Vec::new(),
        };
        let page = render(&report, &Rules::load().expect("rules"));
        assert!(!page.contains("<script") && !page.contains(" src=") && !page.contains("<link"));
        assert!(page.contains("<span class=\"cant_tell\">can&#39;t tell</span>"));
        assert!(!page.contains("nothing to change"));
    }
}
