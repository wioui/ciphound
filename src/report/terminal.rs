//! The answer in a terminal: what to change first, then what is used, and the next dates.
//!
//! The first screen holds in the terminal, or in 80 columns and 24 lines, with the command above it
//! and the prompt below. `--all` has no limit.

use crate::clean;
use crate::fix;
use crate::judge::TERRAPIN;
use crate::look::mail;
use crate::model::{
    Answer, Event, Fix, Judged, Kind, NotRead, Origin, Report, Risk, Role, Seen, Service, Standing,
    State, Steps, Subject, When,
};
use crate::report::{whippet, words};
use crate::rules::{ProductKind, Rules};

pub(super) const BOLD: &str = "1";
pub(super) const FAINT: &str = "2";
const RED: &str = "31";
const GREEN: &str = "32";
const YELLOW: &str = "33";
const MAGENTA: &str = "35";
const CYAN: &str = "36";

/// The command and the prompt.
const AROUND: usize = 2;
const FIXES: usize = 3;
/// The columns where the text starts: next to a fact, a use, the title of a fix and its steps.
const FACT: usize = 16;
const USE: usize = 18;
const TITLE: usize = 5;
const STEP: usize = 14;

pub(super) fn state_styles(state: State) -> &'static [&'static str] {
    match state {
        State::Weak => &[BOLD, RED],
        State::Stops => &[BOLD, YELLOW],
        State::ReadableLater => &[BOLD, MAGENTA],
        State::Plan => &[CYAN],
        State::CantTell => &[BOLD],
        State::Fine => &[GREEN],
    }
}

fn risk_colour(risk: Risk) -> &'static str {
    match risk {
        Risk::Safe => GREEN,
        Risk::Test => YELLOW,
        Risk::Ask => MAGENTA,
    }
}

pub(super) fn len(text: &str) -> usize {
    text.chars().count()
}

/// The terminal, and how much to show in it.
#[derive(Debug, Clone, Copy)]
pub struct Screen {
    pub width: usize,
    pub height: usize,
    pub color: bool,
    pub ascii_only: bool,
    pub everything: bool,
    pub whippet: bool,
}

impl Screen {
    /// The last column used: the same margin of 2 on both sides.
    pub(super) fn right(&self) -> usize {
        self.width.clamp(60, 100) - 2
    }

    pub(super) fn paint(&self, text: &str, styles: &[&str]) -> String {
        if !self.color || text.is_empty() || styles.is_empty() {
            return text.to_owned();
        }
        format!("\x1b[{}m{text}\x1b[0m", styles.join(";"))
    }

    /// The first line: what was asked, and in a few words whether there is something to do.
    pub(super) fn headline(&self, target: &str, status: &str, styles: &[&str]) -> Vec<String> {
        let room = self.right().saturating_sub(2 + 2 + len(status));
        let target = clean::text(target, room);
        let gap = self.right().saturating_sub(2 + len(&target) + len(status));
        vec![format!(
            "  {}{}{}",
            self.paint(&target, &[BOLD]),
            " ".repeat(gap),
            self.paint(status, styles)
        )]
    }

    /// Text that starts at a column, on as many lines as it needs.
    pub(super) fn block(&self, text: &str, column: usize, styles: &[&str]) -> Vec<String> {
        let lines = wrap(text, self.right().saturating_sub(column)).into_iter();
        lines
            .map(|line| format!("{}{}", " ".repeat(column), self.paint(&line, styles)))
            .collect()
    }

    /// A label, then text next to it.
    fn labelled(&self, from: usize, label: &str, text: &str, column: usize) -> Vec<String> {
        let mut lines = self.block(text, column, &[]);
        if let Some(first) = lines.first_mut() {
            let gap = column.saturating_sub(from + len(label)).max(1);
            *first = format!(
                "{}{}{}{}",
                " ".repeat(from),
                self.paint(label, &[FAINT]),
                " ".repeat(gap),
                first.trim_start()
            );
        }
        lines
    }

    /// "weak today: TLS 1.0 is still accepted", with the colour of the state.
    pub(super) fn titled(
        &self,
        state: State,
        words: &str,
        title: &str,
        room: usize,
    ) -> Vec<String> {
        let mut lines = wrap(&format!("{words}: {title}"), room).into_iter();
        let first = lines.next().unwrap_or_default();
        let first = match first.strip_prefix(words) {
            Some(rest) => self.paint(words, state_styles(state)) + &self.paint(rest, &[BOLD]),
            None => self.paint(&first, &[BOLD]),
        };
        std::iter::once(first)
            .chain(lines.map(|line| self.paint(&line, &[BOLD])))
            .collect()
    }
}

/// Break between words. A word longer than the line stays whole: a link has to be copied.
pub(super) fn wrap(text: &str, room: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for word in text.split(' ') {
        match lines.last_mut() {
            Some(line) if len(line) + 1 + len(word) <= room => {
                line.push(' ');
                line.push_str(word);
            }
            _ => lines.push(word.to_owned()),
        }
    }
    lines
}

pub fn render(report: &Report, rules: &Rules, screen: Screen) -> String {
    let view = View::of(report, rules, screen);
    let text = match screen.everything {
        true => view.everything(),
        false => view.first_screen(),
    };
    if screen.ascii_only {
        to_ascii(&text)
    } else {
        text
    }
}

/// What ciphound says when nobody asks for anything: what it is, and how to ask.
pub fn welcome(slogan: &str, examples: &[(&str, &str)], screen: Screen) -> String {
    let title = vec![screen.paint("ciphound", &[BOLD, GREEN]), slogan.to_owned()];
    let column = examples.iter().map(|(command, _)| len(command)).max();
    let column = column.unwrap_or(0);
    let lines = examples.iter().map(|(command, what)| {
        let command = screen.paint(&format!("{command:column$}"), &[CYAN]);
        format!("  {command}   {what}")
    });
    let text = join(&[beside_whippet(&title, screen), lines.collect()]);
    if screen.ascii_only {
        to_ascii(&text)
    } else {
        text
    }
}

/// Two or three short lines, at the height of its head.
fn beside_whippet(text: &[String], screen: Screen) -> Vec<String> {
    let indented = |line: &String| format!("  {line}");
    if !screen.whippet || screen.width < 2 * whippet::WIDTH + 10 {
        return text.iter().map(indented).collect();
    }
    let rows = whippet::to_terminal().into_iter().enumerate();
    let lines = rows.map(|(at, row)| {
        let text = at.checked_sub(3).and_then(|at| text.get(at));
        format!("  {row}   {}", text.map_or("", String::as_str))
    });
    lines.map(|line| line.trim_end().to_owned()).collect()
}

/// The same text for terminals that cannot print UTF-8.
pub(super) fn to_ascii(text: &str) -> String {
    text.replace('…', "...")
        .chars()
        .map(|c| if c.is_ascii() { c } else { '?' })
        .collect()
}

/// Blocks with an empty line between them.
pub(super) fn join(blocks: &[Vec<String>]) -> String {
    let blocks = blocks.iter().filter(|block| !block.is_empty());
    let blocks: Vec<String> = blocks.map(|block| block.join("\n")).collect();
    format!("\n{}\n", blocks.join("\n\n"))
}

struct View<'a> {
    report: &'a Report,
    rules: &'a Rules,
    screen: Screen,
    /// What you can change, and what waits for someone else.
    mine: Vec<&'a Fix>,
    waits: Vec<&'a Fix>,
    /// The doubts that can hide something to change, and the others.
    doubts: Vec<&'a NotRead>,
    others: usize,
    /// The lines that name a certificate that is somewhere else.
    named: Vec<String>,
}

impl<'a> View<'a> {
    fn of(report: &'a Report, rules: &'a Rules, screen: Screen) -> Self {
        let (waits, mine) = report.fixes.iter().partition(|fix| fix.kind == Kind::Wait);
        let not_read = report.ports.iter().flat_map(|port| &port.seen.not_read);
        let (doubts, others): (Vec<_>, Vec<_>) =
            not_read.partition(|doubt| fix::matters(doubt.what));
        let (named, others): (Vec<_>, Vec<_>) =
            others.into_iter().partition(|it| it.what == Subject::Named);
        Self {
            report,
            rules,
            screen,
            mine,
            waits,
            doubts,
            others: others.len(),
            named: named.iter().map(|it| it.place.to_string()).collect(),
        }
    }

    /// As many fixes as the screen can hold, three at most, and always one.
    fn first_screen(&self) -> String {
        let most = self.mine.len().min(FIXES);
        let least = most.min(1);
        let room = self.screen.height.saturating_sub(AROUND);
        let fits = |text: &String| text.lines().count() <= room;
        let full = (least..=most)
            .rev()
            .map(|fixes| self.screen_of(fixes, true));
        // A screen that is still too long gives its doubts to the footer, and the dates that refuse
        // nothing.
        full.chain(std::iter::once_with(|| self.screen_of(least, false)))
            .find(fits)
            .unwrap_or_else(|| self.screen_of(least, false))
    }

    fn screen_of(&self, fixes: usize, is_full: bool) -> String {
        let mut blocks = vec![self.head()];
        let shown = self.mine.iter().take(fixes).enumerate();
        blocks.extend(shown.map(|(at, fix)| self.fix(at + 1, fix)));
        blocks.push(self.waiting());
        let dates = self.dates(is_full);
        blocks.push(self.facts(&dates));
        if is_full {
            blocks.push(self.cant_tell());
        }
        // The first line counts the doubts next to the changes.
        let is_told = is_full || !self.mine.is_empty();
        let not_read = self.others + if is_told { 0 } else { self.doubts.len() };
        let later = self.report.events.len() - dates.len();
        blocks.push(self.footer(self.mine.len() - fixes, later, not_read));
        join(&blocks)
    }

    /// The days to show: the next ones, or only those when something is refused. Always one.
    fn dates(&self, is_full: bool) -> Vec<&'a Event> {
        // A folder can hold the certificates of a hundred sites.
        const MOST: usize = 5;
        let mut left = match (self.screen.everything, is_full) {
            (true, _) => usize::MAX,
            (_, true) => MOST,
            (_, false) => 0,
        };
        let mut is_shown = |event: &&Event| {
            let is_shown = event.is_refusal || left > 0;
            left = left.saturating_sub(usize::from(!event.is_refusal));
            is_shown
        };
        let events = self.report.events.iter();
        let mut shown: Vec<&Event> = events.filter(&mut is_shown).collect();
        if shown.is_empty() {
            shown.extend(self.report.events.first());
        }
        shown
    }

    fn everything(&self) -> String {
        let mut blocks = vec![self.head()];
        let fixes = self.mine.iter().enumerate();
        blocks.extend(fixes.map(|(at, fix)| self.fix(at + 1, fix)));
        blocks.push(self.waiting());
        blocks.push(self.facts(&self.dates(true)));
        blocks.extend(self.report.ports.iter().map(|port| self.every_use(port)));
        blocks.push(self.not_read());
        blocks.push(self.footer(0, 0, 0));
        join(&blocks)
    }

    /// The server, and in a few words whether there is something to do.
    fn head(&self) -> Vec<String> {
        let (state, status) = words::verdict(self.report);
        let styles = match state {
            Some(State::Fine) => &[BOLD, GREEN][..],
            Some(state) => state_styles(state),
            None => &[BOLD][..],
        };
        let screen = self.screen;
        if screen.whippet && state == Some(State::Fine) {
            let room = screen.right().saturating_sub(2 + 2 + len(&status));
            let lines = [
                screen.paint(&clean::text(&self.report.title, room), &[BOLD]),
                screen.paint(&status, styles),
            ];
            return beside_whippet(&lines, screen);
        }
        screen.headline(&self.report.title, &status, styles)
    }

    fn state(&self, fix: &Fix) -> String {
        words::state(fix.state, fix.when, self.report.day)
    }

    // --- a change --------------------------------------------------------------------------------

    fn fix(&self, rank: usize, fix: &Fix) -> Vec<String> {
        let screen = self.screen;
        let risk = fix.risk.word();
        let words = self.state(fix);
        let room = screen.right().saturating_sub(TITLE + 2 + len(risk));
        let first = wrap(&format!("{words}: {}", fix.title), room);
        let gap = (room + 2).saturating_sub(first.first().map_or(0, |line| len(line)));
        let mut title = screen
            .titled(fix.state, &words, &fix.title, room)
            .into_iter();
        // Two columns for the rank: the tenth change stays in line with the others.
        let number = rank.to_string();
        let after = " ".repeat(3_usize.saturating_sub(len(&number)).max(1));
        let mut lines = vec![format!(
            "  {}{after}{}{}{}",
            screen.paint(&number, &[FAINT]),
            title.next().unwrap_or_default(),
            " ".repeat(gap),
            screen.paint(risk, &[risk_colour(fix.risk)])
        )];
        lines.extend(title.map(|line| format!("{}{line}", " ".repeat(TITLE))));
        lines.extend(self.only_at(fix));
        if let Some(place) = self.place(fix) {
            lines.extend(screen.labelled(TITLE, "Where", &place, STEP));
        }
        lines.extend(self.steps("Change", &fix.change));
        if screen.everything {
            let others = fix.others.iter();
            lines.extend(others.flat_map(|(name, change)| self.steps(name, change)));
        } else if !fix.others.is_empty() {
            // Nothing shows which server it is, or the system has a way of its own.
            let names: Vec<&String> = fix.others.iter().map(|(name, _)| name).collect();
            let others = format!("{}: --all", words::listed(&names));
            lines.extend(screen.labelled(TITLE, "Or", &others, STEP));
        }
        lines.extend(screen.labelled(TITLE, "Undo", &fix.undo, STEP));
        lines.extend(screen.labelled(TITLE, "Check", &self.check(), STEP));
        if screen.everything
            && let Some(source) = &fix.source
        {
            lines.extend(screen.labelled(TITLE, "Why", &source.url, STEP));
        }
        lines
    }

    /// The file and its line, the tool, or the port of this machine. A server is in the headline.
    fn place(&self, fix: &Fix) -> Option<String> {
        if fix.place.port == 0 {
            return (!fix.place.host.is_empty()).then(|| fix.place.to_string());
        }
        if !self.report.target.is_empty() {
            return None;
        }
        let mut ports = self.report.ports.iter();
        let port = ports.find(|port| port.seen.place.port == fix.place.port);
        let program = port.and_then(|port| port.seen.program.as_deref());
        Some(match program {
            Some(program) => format!("port {}, {program}", fix.place.port),
            None => format!("port {}", fix.place.port),
        })
    }

    /// The command that shows if a change worked.
    fn check(&self) -> String {
        words::check(&self.report.target)
    }

    /// The address, when the two addresses of a name are not the same server.
    fn only_at(&self, fix: &Fix) -> Vec<String> {
        let mut ports = self.report.ports.iter();
        let port = ports.find(|port| port.seen.place.port == fix.place.port);
        let is_split = port.is_some_and(|port| fix::addresses(port).len() > 1);
        match fix.place.address.filter(|_| is_split) {
            Some(address) => {
                let text = format!("only at {address}");
                self.screen.labelled(TITLE, "Where", &text, STEP)
            }
            None => Vec::new(),
        }
    }

    fn steps(&self, label: &str, steps: &Steps) -> Vec<String> {
        let screen = self.screen;
        // A list of SSH has to stay on one line, and a line that is cut breaks what it is pasted in.
        let room = screen.right().saturating_sub(STEP + 2);
        let mut pasted = steps.lines.iter().flat_map(|line| continued(line, room));
        if !screen.everything && pasted.any(|line| len(&line) > room) {
            let too_long = match steps.lines.len() {
                1 => "The new line is too long for this screen: --all shows it",
                _ => "The new lines are too long for this screen: --all shows them",
            };
            let say = format!("{}. {too_long}", steps.say);
            return screen.labelled(TITLE, label, &say, STEP);
        }
        let say = match steps.lines.is_empty() {
            true => steps.say.clone(),
            false => format!("{}:", steps.say),
        };
        let mut lines = screen.labelled(TITLE, label, &say, STEP);
        lines.extend(self.to_paste(&steps.lines));
        if !screen.everything {
            return lines;
        }
        if !steps.then.is_empty() {
            lines.extend(screen.block("Then:", STEP, &[]));
            lines.extend(self.to_paste(&steps.then));
        }
        if let Some(source) = &steps.source {
            lines.extend(screen.block(&source.url, STEP, &[FAINT]));
        }
        lines
    }

    /// Lines of settings or commands, whole.
    fn to_paste(&self, lines: &[String]) -> Vec<String> {
        let room = self.screen.right().saturating_sub(STEP + 2);
        let lines = lines.iter().flat_map(|line| continued(line, room));
        let indent = " ".repeat(STEP + 2);
        lines
            .map(|line| format!("{indent}{}", self.screen.paint(&line, &[CYAN])))
            .collect()
    }

    fn waiting(&self) -> Vec<String> {
        let screen = self.screen;
        let room = screen.right().saturating_sub(2);
        let mut lines = Vec::new();
        let mut holders: Vec<Option<&String>> = Vec::new();
        let (worst, _) = words::verdict(self.report);
        for fix in &self.waits {
            if !holders.contains(&fix.holder.as_ref()) {
                holders.push(fix.holder.as_ref());
            }
        }
        for holder in holders {
            let is_theirs = |fix: &&&Fix| fix.holder.as_ref() == holder;
            let waits: Vec<&Fix> = self.waits.iter().filter(is_theirs).copied().collect();
            // The tools of one folder say the same: one line on the first screen.
            let folded = tools_without(&waits).filter(|_| !screen.everything);
            let rest: Vec<&Fix> = match folded {
                Some(_) => waits.iter().filter(|fix| !is_tool(fix)).copied().collect(),
                None => waits.clone(),
            };
            for fix in &rest {
                // The headline already says the state of a single one.
                let is_alone = self.waits.len() == 1 && worst == Some(fix.state);
                let title = match is_alone {
                    true => wrap(&words::sentence(&self.wait_title(fix)), room),
                    false => {
                        let title = self.wait_title(fix);
                        screen.titled(fix.state, &self.state(fix), &title, room)
                    }
                };
                lines.extend(title.into_iter().map(|line| format!("  {line}")));
            }
            if let (Some(title), Some(first)) = (folded, waits.iter().find(|fix| is_tool(fix))) {
                let title = screen.titled(first.state, &self.state(first), &title, room);
                lines.extend(title.into_iter().map(|line| format!("  {line}")));
            }
            let Some(holder) = holder else {
                continue;
            };
            let mut says = vec![format!("Waits for {holder}")];
            for fix in &waits {
                if !fix.change.say.is_empty() && !says.contains(&fix.change.say) {
                    says.push(fix.change.say.clone());
                }
            }
            lines.extend(screen.block(&says.join(". "), 2, &[BOLD]));
        }
        lines
    }

    /// On this machine, "SSH" is not enough: the port says which one.
    fn wait_title(&self, fix: &Fix) -> String {
        match self.report.target.is_empty() && fix.place.port != 0 {
            true => format!("port {}: {}", fix.place.port, fix.title),
            false => fix.title.clone(),
        }
    }

    // --- what is used, and the days --------------------------------------------------------------

    fn facts(&self, events: &[&Event]) -> Vec<String> {
        let screen = self.screen;
        let mut lines = Vec::new();
        // For this machine, the notes say what listens.
        let ports = self.report.ports.iter();
        let ports = ports.filter(|_| !self.report.target.is_empty());
        let uses = ports.flat_map(|port| used(port, self.rules));
        for (at, text) in uses.enumerate() {
            let label = if at == 0 { "Uses" } else { "" };
            lines.extend(screen.labelled(2, label, &text, FACT));
        }
        let notes = self.report.notes.iter().cloned();
        for (label, text) in notes.chain(crate::profile::lines(self.report)) {
            lines.extend(screen.labelled(2, &label, &text, FACT));
        }
        for (at, text) in self.said().iter().enumerate() {
            let label = if at == 0 { "Found" } else { "" };
            lines.extend(screen.labelled(2, label, text, FACT));
        }
        if !self.named.is_empty() && !screen.everything {
            let text = format!(
                "the certificate that {} names. Ask its site: ciphound example.com",
                words::a_few(&self.named, 2)
            );
            lines.extend(screen.labelled(2, "Not read", &text, FACT));
        }
        for event in events {
            let text = match event.more.as_str() {
                "" => event.what.clone(),
                more => format!("{}. {more}", event.what),
            };
            lines.extend(screen.labelled(2, &words::short_day(event.day), &text, FACT));
        }
        lines
    }

    /// "weak today: 3DES, RC4 and 4 others", for a CBOM, and for files without any change: nothing
    /// else names them.
    fn said(&self) -> Vec<String> {
        let is_alone = self.report.fixes.is_empty();
        let ports = self.report.ports.iter();
        let ports = ports.filter(|port| match port.seen.origin {
            Origin::Bom => true,
            Origin::File => is_alone,
            _ => false,
        });
        let answers: Vec<&Answer> = ports.flat_map(|port| &port.answers).collect();
        let line = |state: State| {
            let mut names: Vec<&str> = Vec::new();
            for answer in answers.iter().filter(|answer| answer.state == state) {
                if !names.contains(&answer.found.algorithm.as_str()) {
                    names.push(&answer.found.algorithm);
                }
            }
            (!names.is_empty()).then(|| format!("{}: {}", state.word(), words::a_few(&names, 4)))
        };
        let states = [State::Weak, State::Stops, State::ReadableLater];
        states.into_iter().filter_map(line).collect()
    }

    /// "TLS 1.0 and TLS 1.1: the server cut the connection", "app/keys.py:6: the value is not on
    /// this line". A few, and the others are in --all.
    fn cant_tell(&self) -> Vec<String> {
        const MOST: usize = 3;
        let mut groups: Vec<(&NotRead, &str, Vec<String>)> = Vec::new();
        for doubt in &self.doubts {
            let what = words::doubt(doubt, false);
            // The one about post-quantum is a whole sentence: it is not in a list of names.
            let is_sentence = |it: &NotRead| it.what == Subject::PostQuantum;
            match groups.iter_mut().find(|(first, _, _)| {
                first.short() == doubt.short() && is_sentence(first) == is_sentence(doubt)
            }) {
                Some((first, reason, subjects)) => {
                    // Their details are not the same: --all has them.
                    if first.reason != doubt.reason {
                        *reason = first.short();
                    }
                    if !subjects.contains(&what) {
                        subjects.push(what);
                    }
                }
                None => groups.push((doubt, &doubt.reason, vec![what])),
            }
        }
        let shown = groups.iter().take(MOST).enumerate();
        let mut lines: Vec<String> = shown
            .flat_map(|(at, (_, reason, subjects))| {
                let label = if at == 0 { "Can't tell" } else { "" };
                // What is about the whole folder does not name it again.
                let text = match subjects.as_slice() {
                    [one] if *one == self.report.title && reason.starts_with("ciphound") => {
                        (*reason).to_owned()
                    }
                    [one] if *one == self.report.title => words::sentence(reason),
                    _ => format!("{}: {reason}", words::a_few(subjects, 3)),
                };
                self.screen.labelled(2, label, &text, FACT)
            })
            .collect();
        if groups.len() > MOST {
            let others = words::plural(groups.len() - MOST, "other doubt");
            lines.extend(
                self.screen
                    .block(&format!("and {others}: --all"), FACT, &[]),
            );
        }
        lines
    }

    fn footer(&self, hidden: usize, later: usize, not_read: usize) -> Vec<String> {
        let mut parts = Vec::new();
        if hidden > 0 {
            parts.push(format!("+{}", words::plural(hidden, "more change")));
        }
        if later > 0 {
            parts.push(format!("+{}", words::plural(later, "more date")));
        }
        if not_read > 0 {
            let more = match self.mine.is_empty() || self.doubts.is_empty() {
                true => "",
                false => " more",
            };
            parts.push(format!("{not_read}{more} not read"));
        }
        if parts.is_empty() {
            parts.push("Everything".to_owned());
        }
        let all = match self.screen.everything {
            true => String::new(),
            false => format!("{}: --all. ", parts.join(", ")),
        };
        let text = format!("{all}Rules of {}", words::day(self.report.rules));
        self.screen.block(&text, 2, &[FAINT])
    }

    // --- everything ------------------------------------------------------------------------------

    /// The uses of one port, from the worst to the best, with the proof of each claim.
    fn every_use(&self, port: &Judged) -> Vec<String> {
        let screen = self.screen;
        let mut title = match (port.seen.origin, port.seen.service) {
            (Origin::Server, service) => format!("{}, {}", port.seen.place, service.word()),
            (_, Service::Other) => port.seen.place.to_string(),
            (_, service) => format!("{}, {}", port.seen.place, service.word()),
        };
        if let Some(greeting) = &port.seen.greeting {
            title += &format!(", {greeting}");
        }
        let mut lines = screen.block(&title, 2, &[BOLD]);
        // Each name once, in its worst state: a name of SSH can hold two algorithms.
        let mut shown: Vec<(Role, String)> = Vec::new();
        for state in State::ALL {
            let answers = port.answers.iter().filter(|answer| {
                let name = (answer.found.role, name_of(answer, &port.seen));
                let is_new = answer.state == state && !shown.contains(&name);
                if is_new {
                    shown.push(name);
                }
                is_new
            });
            for (at, (first, names)) in groups(answers, &port.seen).iter().enumerate() {
                let label = if at == 0 { state.word() } else { "" };
                let text = format!("{}: {}", first.found.role.word(), names.join(", "));
                lines.extend(screen.labelled(2, label, &text, USE));
                if state != State::Fine {
                    lines.extend(proof(first, screen));
                }
            }
        }
        lines
    }

    fn not_read(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let doubts = self
            .report
            .ports
            .iter()
            .flat_map(|port| &port.seen.not_read);
        for (at, doubt) in doubts.enumerate() {
            let label = if at == 0 { "Not read" } else { "" };
            let text = format!("{}: {}", words::doubt(doubt, true), doubt.reason);
            lines.extend(self.screen.labelled(2, label, &text, FACT));
            lines.extend(self.screen.block(&doubt.next, FACT, &[FAINT]));
        }
        lines
    }
}

/// A long command on several lines, that still paste as one in a shell. A line of settings stays
/// whole.
fn continued(line: &str, room: usize) -> Vec<String> {
    if len(line) <= room || !line.starts_with("aws ") {
        return vec![line.to_owned()];
    }
    let mut lines: Vec<String> = Vec::new();
    for word in line.split(' ') {
        match lines.last_mut() {
            // Two columns for the mark that continues the command.
            Some(line) if len(line) + 1 + len(word) + 2 <= room => {
                line.push(' ');
                line.push_str(word);
            }
            Some(line) => {
                line.push_str(" \\");
                lines.push(format!("  {word}"));
            }
            None => lines.push(word.to_owned()),
        }
    }
    lines
}

/// "TLS 1.3 with X25519MLKEM768. This is Cloudflare's answer, not your server's". One line for
/// each address, when they do not answer the same.
pub(super) fn used(port: &Judged, rules: &Rules) -> Vec<String> {
    // The others say it in the notes of their report.
    if port.seen.origin != Origin::Server || port.seen.service == Service::Other {
        return Vec::new();
    }
    let addresses = fix::addresses(port);
    let is_mail = port.seen.is_mail();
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
        let exchange = chosen(Role::KeyExchange);
        let protocol = |it: &&&Answer| it.found.role == Role::Protocol;
        let mut text = match (port.seen.service, exchange) {
            (Service::Tls, Some(exchange)) => {
                let version = chosen(Role::Protocol).map_or("TLS", |it| &it.found.algorithm);
                let text = format!("{version} with {}", exchange.found.algorithm);
                match fix::refused(port, *address) {
                    Some(who) => format!("{text}, but {who} refuse it"),
                    None => text,
                }
            }
            (Service::Tls, None) => {
                let version = answers.iter().find(protocol);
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
        if is_mail && mail::starts_in_clear(port.seen.place.port) {
            text += ", after STARTTLS";
        }
        if let Some(address) = address.filter(|_| addresses.len() > 1) {
            text += &format!(", at {address}");
        }
        lines.push(text);
        match fix::site(&answers) {
            Some(site) if site.is_root && !site.public => {
                let who = if is_mail {
                    "nobody can check it"
                } else {
                    "browsers do not trust it"
                };
                lines.push(format!("A certificate that signs itself: {who}"));
            }
            Some(site) if site.has_wrong_name => {
                let name = &site.name;
                lines.push(match is_mail {
                    true => format!("The certificate is for {name}, and not for this name"),
                    false => format!("The certificate is for {name}: browsers refuse it here"),
                });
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

/// The answers that have the same proof, with their names.
fn groups<'a>(
    answers: impl Iterator<Item = &'a Answer>,
    seen: &Seen,
) -> Vec<(&'a Answer, Vec<String>)> {
    let mut groups: Vec<(&Answer, Vec<String>)> = Vec::new();
    for answer in answers {
        let mut name = name_of(answer, seen);
        if answer.found.standing == Standing::Chosen
            && answer.found.role != Role::Protocol
            && answer.found.certificate.is_none()
        {
            name += " (chosen)";
        }
        if answer.flaw.as_deref() == Some(TERRAPIN) {
            name += " (Terrapin)";
        }
        let is_same = |(first, _): &&mut (&Answer, Vec<String>)| {
            let is_same = (&first.why, &first.changes, &first.source)
                == (&answer.why, &answer.changes, &answer.source);
            first.found.role == answer.found.role && (answer.state == State::Fine || is_same)
        };
        match groups.iter_mut().find(is_same) {
            Some((_, names)) => names.push(name),
            None => groups.push((answer, vec![name])),
        }
    }
    groups
}

/// "P-256 of WE1", "ssh-rsa", "TLS 1.0, line 12", "MD5 in app/vault.py:26"
fn name_of(answer: &Answer, seen: &Seen) -> String {
    let found = &answer.found;
    // A CBOM names the files of its uses, and a tool the line that sets its list.
    let is_elsewhere = found.place.port == 0 && found.place.host != seen.place.host;
    match (seen.service, &found.certificate) {
        (_, None) if is_elsewhere => format!("{} in {}", found.algorithm, found.place),
        (Service::Ssh, _) if found.place.line == 0 => found.written.clone(),
        // In a file of SSH, the name is the first word: "ssh-rsa in: HostKeyAlgorithms ssh-rsa".
        (Service::Ssh, None) => {
            let name = found.written.split(' ').next().unwrap_or_default();
            format!("{name}, line {}", found.place.line)
        }
        (_, None) if found.place.line > 0 => {
            format!("{}, line {}", found.algorithm, found.place.line)
        }
        (_, None) => found.algorithm.clone(),
        (_, Some(certificate)) => {
            format!("{} of {}", found.algorithm, certificate.name)
        }
    }
}

const NO_POST_QUANTUM: &str = " has no post-quantum";

/// A tool of this machine that waits for its maker.
fn is_tool(fix: &Fix) -> bool {
    let place = &fix.place;
    place.port == 0
        && place.line == 0
        && fix.title.starts_with(&place.host)
        && fix.title.contains(NO_POST_QUANTUM)
}

/// "/usr/bin/git, curl and openssl have no post-quantum", for three tools or more.
fn tools_without(waits: &[&Fix]) -> Option<String> {
    let tools: Vec<&str> = waits
        .iter()
        .filter(|fix| is_tool(fix))
        .map(|fix| fix.place.host.as_str())
        .collect();
    if tools.len() < 3 {
        return None;
    }
    let names = crate::fix::short_names(&tools);
    Some(format!("{} have no post-quantum", words::listed(&names)))
}

fn proof(answer: &Answer, screen: Screen) -> Vec<String> {
    let mut lines = Vec::new();
    if !answer.why.is_empty() {
        lines.extend(screen.block(&answer.why, USE, &[FAINT]));
    }
    if answer.changes.is_empty() {
        let link = answer.source.iter();
        lines.extend(link.flat_map(|link| screen.block(&link.url, USE, &[FAINT])));
    }
    for change in &answer.changes {
        let when = match change.when {
            When::Day(on) => words::day(on),
            When::NextRelease => "its next release".to_owned(),
        };
        let text = format!("{}, {when}: {}", change.who, change.source.url);
        lines.extend(screen.block(&text, USE, &[FAINT]));
    }
    lines
}
