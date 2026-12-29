//! Read the settings of `ssh`, before `ssh` is started: what would run a command, and which line
//! chooses the key exchange.
//!
//! For each keyword, the first value wins. See https://man.openbsd.org/ssh_config

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use crate::clean;

/// The name that `ssh` is started with: only what is set for every server applies to it.
pub const HOST: &str = "any-server.invalid";
const LARGEST: u64 = 256 * 1024;
/// The limit of OpenSSH for `Include`.
const DEEPEST: usize = 16;
const MOST_FILES: usize = 128;

/// The line that sets the key exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub file: String,
    pub line: usize,
    pub value: String,
    /// False when it is under a `Match` that only `ssh` can answer.
    pub is_sure: bool,
}

#[derive(Debug, Default)]
pub struct Settings {
    /// Why `ssh` must not be started.
    pub danger: Option<String>,
    pub key_exchanges: Option<Setting>,
}

/// Does a block apply? From no to yes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Applies {
    No,
    Maybe,
    Yes,
}

struct Reader<'a> {
    home: &'a Path,
    /// Where a relative `Include` is.
    base: PathBuf,
    is_final: bool,
    saw_final: bool,
    files: usize,
    found: Settings,
}

/// The file of the user, then the one of the system.
pub fn read(home: &Path, system: &[PathBuf]) -> Settings {
    let mut reader = Reader {
        home,
        base: PathBuf::new(),
        is_final: false,
        saw_final: false,
        files: 0,
        found: Settings::default(),
    };
    // `Match final` makes `ssh` read everything a second time.
    for is_final in [false, true] {
        if is_final && !reader.saw_final {
            break;
        }
        reader.is_final = is_final;
        reader.files = 0;
        reader.base = home.join(".ssh");
        reader.file(&home.join(".ssh/config"), Applies::Yes, 0);
        for file in system {
            reader.base = file.parent().unwrap_or(Path::new("/")).to_owned();
            reader.file(file, Applies::Yes, 0);
        }
    }
    reader.found
}

impl Reader<'_> {
    fn doubt(&mut self, why: String) {
        self.found
            .danger
            .get_or_insert_with(|| format!("its settings cannot be checked: {why}"));
    }

    fn short(&self, path: &Path) -> String {
        let text = match path.strip_prefix(self.home) {
            Ok(rest) => format!("~/{}", rest.display()),
            Err(_) => path.display().to_string(),
        };
        clean::text(&text, 200)
    }

    fn file(&mut self, path: &Path, outer: Applies, depth: usize) {
        let path = followed(path);
        let meta = match std::fs::metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => return,
            Err(_) => return self.doubt(format!("{} cannot be opened", self.short(&path))),
        };
        self.files += 1;
        if depth > DEEPEST || self.files > MOST_FILES {
            return self.doubt("they include too many files".to_owned());
        }
        if !meta.is_file() || meta.len() > LARGEST {
            return self.doubt(format!("{} is not a small file", self.short(&path)));
        }
        let mut bytes = Vec::new();
        let read =
            std::fs::File::open(&path).and_then(|file| file.take(LARGEST).read_to_end(&mut bytes));
        if read.is_err() {
            return self.doubt(format!("{} cannot be read", self.short(&path)));
        }
        let mut applies = outer;
        for (at, line) in String::from_utf8_lossy(&bytes).lines().enumerate() {
            let Some((keyword, values)) = words(line) else {
                continue;
            };
            match keyword.as_str() {
                "host" => applies = outer.min(host(&values)),
                "match" => applies = outer.min(self.matching(&values, &path, at + 1)),
                "include" => {
                    for name in &values {
                        for file in self.included(name) {
                            self.file(&file, applies, depth + 1);
                        }
                    }
                }
                "kexalgorithms" if applies != Applies::No => {
                    let setting = Setting {
                        file: clean::text(&path.display().to_string(), 300),
                        line: at + 1,
                        value: clean::text(&values.join(" "), 500),
                        is_sure: applies == Applies::Yes,
                    };
                    self.found.key_exchanges.get_or_insert(setting);
                }
                _ => {}
            }
        }
    }

    fn matching(&mut self, values: &[String], path: &Path, line: usize) -> Applies {
        let mut result = Applies::Yes;
        let mut values = values.iter();
        while let Some(word) = values.next() {
            let (is_not, word) = match word.strip_prefix('!') {
                Some(word) => (true, word),
                None => (false, word.as_str()),
            };
            let (name, joined) = match word.split_once('=') {
                Some((name, argument)) => (name.to_ascii_lowercase(), Some(argument.to_owned())),
                None => (word.to_ascii_lowercase(), None),
            };
            let mut argument = || joined.clone().or_else(|| values.next().cloned());
            let one = match name.as_str() {
                "all" => Applies::Yes,
                "final" | "canonical" => {
                    self.saw_final = true;
                    if self.is_final {
                        Applies::Yes
                    } else {
                        Applies::No
                    }
                }
                "host" | "originalhost" => {
                    let list = argument().unwrap_or_default();
                    host(&list.split(',').map(str::to_owned).collect::<Vec<_>>())
                }
                "exec" => {
                    let place = format!("{}:{line}", self.short(path));
                    self.found.danger.get_or_insert_with(|| {
                        format!("its settings run a command: Match exec, in {place}")
                    });
                    argument();
                    Applies::Maybe
                }
                _ => {
                    argument();
                    Applies::Maybe
                }
            };
            let one = match (is_not, one) {
                (true, Applies::Yes) => Applies::No,
                (true, Applies::No) => Applies::Yes,
                (_, one) => one,
            };
            result = result.min(one);
        }
        result
    }

    /// The files that an `Include` names, with "*" and "?".
    fn included(&mut self, name: &str) -> Vec<PathBuf> {
        let is_other_user = name.starts_with('~') && !name.starts_with("~/");
        if is_other_user || name.contains(['$', '%', '[', '\\']) {
            let name = clean::text(name, 100);
            self.doubt(format!("ciphound cannot follow Include {name}"));
            return Vec::new();
        }
        let full = match name.strip_prefix("~/") {
            Some(rest) => self.home.join(rest),
            None => self.base.join(name),
        };
        let mut paths = vec![PathBuf::new()];
        for part in full.components() {
            let text = part.as_os_str().to_string_lossy();
            if !text.contains(['*', '?']) {
                paths.iter_mut().for_each(|path| path.push(part));
                continue;
            }
            let pattern: Vec<char> = text.chars().collect();
            let mut next = Vec::new();
            for path in &paths {
                let Ok(entries) = std::fs::read_dir(path) else {
                    continue;
                };
                for entry in entries.flatten().take(1000) {
                    let found = entry.file_name();
                    let found = found.to_string_lossy();
                    let is_hidden = found.starts_with('.') && !text.starts_with('.');
                    if !is_hidden && wildcard(&pattern, &found) {
                        next.push(entry.path());
                    }
                }
            }
            next.sort();
            if next.len() > MOST_FILES {
                self.doubt("they include too many files".to_owned());
                next.truncate(MOST_FILES);
            }
            paths = next;
        }
        paths
    }
}

/// The file behind a link, without changing the folders above it: "/etc" stays "/etc".
fn followed(path: &Path) -> PathBuf {
    let mut path = path.to_owned();
    for _ in 0..8 {
        let Ok(target) = std::fs::read_link(&path) else {
            break;
        };
        path = path.parent().unwrap_or(Path::new("/")).join(target);
    }
    path
}

/// The keyword in small letters, and its values. None for an empty line or a comment.
fn words(line: &str) -> Option<(String, Vec<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let (keyword, rest) = line.split_at(end);
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    let mut values = Vec::new();
    let mut value = String::new();
    let mut quote = None;
    for c in rest.chars() {
        match quote {
            Some(end) if c == end => quote = None,
            Some(_) => value.push(c),
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '#' && value.is_empty() => break,
            None if c.is_whitespace() => {
                if !value.is_empty() {
                    values.push(std::mem::take(&mut value));
                }
            }
            None => value.push(c),
        }
    }
    if !value.is_empty() {
        values.push(value);
    }
    Some((keyword.replace('"', "").to_ascii_lowercase(), values))
}

/// One "!name" that matches refuses all.
fn host(patterns: &[String]) -> Applies {
    let mut result = Applies::No;
    for pattern in patterns {
        let (is_not, pattern) = match pattern.strip_prefix('!') {
            Some(pattern) => (true, pattern),
            None => (false, pattern.as_str()),
        };
        let pattern: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
        if wildcard(&pattern, HOST) {
            if is_not {
                return Applies::No;
            }
            result = Applies::Yes;
        }
    }
    result
}

/// "*" is any text, "?" any letter. Without recursion: a long pattern cannot hurt.
fn wildcard(pattern: &[char], text: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let (mut at, mut of, mut star) = (0, 0, None);
    while of < text.len() {
        match pattern.get(at) {
            Some('*') => {
                star = Some((at, of));
                at += 1;
            }
            Some(&c) if c == '?' || text.get(of) == Some(&c) => {
                at += 1;
                of += 1;
            }
            _ => match star {
                Some((back, from)) => {
                    at = back + 1;
                    of = from + 1;
                    star = Some((back, from + 1));
                }
                None => return false,
            },
        }
    }
    pattern.iter().skip(at).all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_text(name: &str, text: &str) -> Settings {
        let home = std::env::temp_dir().join(format!("ciphound-{name}-{}", std::process::id()));
        std::fs::create_dir_all(home.join(".ssh/more")).expect("a folder");
        std::fs::write(home.join(".ssh/config"), text).expect("a file");
        std::fs::write(home.join(".ssh/more/a.conf"), "Kexalgorithms=^included\n").expect("a file");
        let settings = read(&home, &[]);
        let _ = std::fs::remove_dir_all(home);
        settings
    }

    #[test]
    fn the_first_line_that_applies_wins() {
        let text = "Host other\n KexAlgorithms no\nHost * !other\n Include more/*.conf\n\
                    KexAlgorithms later\n";
        let settings = read_text("first", text);
        let found = settings.key_exchanges.expect("a line");
        assert_eq!(
            (found.value.as_str(), found.line, found.is_sure),
            ("^included", 1, true)
        );
        assert_eq!(settings.danger, None);
    }

    #[test]
    fn a_command_in_the_settings_is_a_danger() {
        for text in [
            "Match exec \"true\"\n",
            "match host nowhere !EXEC=true\n",
            "Host nowhere\n  Match=exec true\n",
            "Include ${HIDDEN}\n",
        ] {
            assert!(read_text("exec", text).danger.is_some(), "{text}");
        }
    }
}
