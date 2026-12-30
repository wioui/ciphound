//! The terminal ciphound runs in: what it can show, and the line that says what is going on.

use std::io::{IsTerminal, Write};

use crate::clean;

#[derive(Debug, Clone)]
pub struct Console {
    pub live: bool,
    pub color: bool,
    pub ascii_only: bool,
    pub shows_status: bool,
}

impl Console {
    pub fn new() -> Self {
        let out = std::io::stdout().is_terminal();
        let err = std::io::stderr().is_terminal();
        Self {
            live: out,
            color: has_colour(out),
            ascii_only: !can_write(&locale()),
            shows_status: has_colour(err) && err,
        }
    }

    pub fn width(&self) -> usize {
        match self.live {
            true => size("COLUMNS", 1).unwrap_or(80),
            false => 80,
        }
    }

    /// The log of a job and a file have no end of the screen: nothing has to be left out there.
    pub fn height(&self) -> usize {
        match self.live {
            true => size("LINES", 0).unwrap_or(24),
            false => usize::MAX,
        }
    }

    /// The mascot is for a person, with a terminal that can draw it.
    pub fn shows_whippet(&self) -> bool {
        self.live && self.color && !self.ascii_only && std::env::var_os("CI").is_none()
    }

    /// Replace the line that says what ciphound is doing.
    pub fn say(&self, text: &str) {
        if self.shows_status {
            let line = clean::text(text, self.width().saturating_sub(6).max(20));
            to_stderr(&format!("\r\x1b[2K  \x1b[2m{line}\x1b[0m"));
        }
    }

    /// Remove that line: nothing of it stays on the screen.
    pub fn quiet(&self) {
        if self.shows_status {
            to_stderr("\r\x1b[2K");
        }
    }

    pub fn write(&self, text: &str) {
        self.quiet();
        to_stdout(&harmless(text));
    }

    /// Text for another program: always UTF-8, even where the terminal is not.
    pub fn write_file(&self, text: &str) {
        self.quiet();
        to_stdout(text);
    }

    /// Something for the person, and not for the program that reads the output.
    pub fn tell(&self, message: &str, more: &str) {
        self.quiet();
        let mut lines = vec![format!("ciphound: {}", clean::text(message, 2000))];
        lines.extend(more.lines().map(|line| clean::text(line, 2000)));
        let text = harmless(&lines.join("\n  "));
        to_stderr(&format!("{text}\n"));
    }
}

impl Default for Console {
    fn default() -> Self {
        Self::new()
    }
}

// A closed pipe is not worth a panic.
fn to_stdout(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

fn to_stderr(text: &str) {
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(text.as_bytes()).and_then(|()| err.flush());
}

/// The same text for a person, and no command for GitHub.
///
/// In the log of a job, GitHub obeys these: "::error::..." first on a line, "##[...]" anywhere.
fn harmless(text: &str) -> String {
    let lines: Vec<String> = text
        .split('\n')
        .map(|line| {
            let space = |c: char| c.is_whitespace() || matches!(c, '\x1c'..='\x1f');
            let body = line.trim_start_matches(space);
            let mut line = line.to_owned();
            if body.starts_with("::") {
                line.insert(line.len() - body.len() + 1, ' ');
            }
            line
        })
        .collect();
    lines.join("\n").replace("##[", "## [")
}

/// https://no-color.org, then the option most tools have to force colours in a CI job.
fn has_colour(is_terminal: bool) -> bool {
    let set = |name| std::env::var_os(name);
    if set("NO_COLOR").is_some_and(|value| !value.is_empty()) {
        return false;
    }
    let forced = [set("FORCE_COLOR"), set("CLICOLOR_FORCE")];
    if forced
        .iter()
        .flatten()
        .any(|value| !value.is_empty() && value != "0")
    {
        return true;
    }
    is_terminal && set("TERM").is_none_or(|term| term != "dumb")
}

/// The locale that names the encoding of the terminal.
fn locale() -> String {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|value| !value.is_empty())
        .unwrap_or_default()
}

/// False when the locale names an encoding other than UTF-8: it cannot draw our signs.
fn can_write(locale: &str) -> bool {
    let Some((_, codeset)) = locale.split_once('.') else {
        return true;
    };
    let codeset = codeset.split('@').next().unwrap_or("").to_ascii_lowercase();
    matches!(codeset.as_str(), "utf-8" | "utf8")
}

/// What the variable says, or the window. `at` is its place in `window`.
fn size(name: &str, at: usize) -> Option<usize> {
    let is_size = |size: &usize| *size > 0;
    let said = std::env::var(name).ok();
    said.and_then(|value| value.trim().parse().ok())
        .filter(is_size)
        .or_else(|| window().map(|size| size[at]).filter(is_size))
}

/// Its rows and its columns.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn window() -> Option<[usize; 2]> {
    use std::ffi::{c_int, c_ulong};

    #[cfg(target_os = "linux")]
    const TIOCGWINSZ: c_ulong = 0x5413;
    #[cfg(target_os = "macos")]
    const TIOCGWINSZ: c_ulong = 0x4008_7468;

    unsafe extern "C" {
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    }

    let mut size = [0u16; 4]; // struct winsize: rows, columns, and two sizes in pixels
    // SAFETY: TIOCGWINSZ writes one winsize, four u16, where the pointer says.
    let done = unsafe { ioctl(1, TIOCGWINSZ, size.as_mut_ptr()) };
    (done == 0).then(|| [usize::from(size[0]), usize::from(size[1])])
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn window() -> Option<[usize; 2]> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locales() {
        assert!(can_write("fr_FR.UTF-8") && can_write("C"));
        assert!(!can_write("fr_FR.ISO8859-1"));
    }

    #[test]
    fn nothing_printed_is_a_command_for_github() {
        assert_eq!(harmless("a::b"), "a::b");
        let cases = [
            "::error::done",
            "  ::add-mask::a",
            "::set-output name=a::b",
            "a ##[error]b",
            "##[group]a",
        ];
        for line in cases {
            let text = harmless(&format!("report\n{line}\n"));
            let starts = text.lines().any(|l| l.trim_start().starts_with("::"));
            assert!(!starts && !text.contains("##["), "{text}");
        }
    }
}
