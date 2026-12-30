//! The files that a file of settings names. The settings of one can be in the other: what ciphound
//! does not read there is said.

use std::path::{Path, PathBuf};

use super::{code_of, is_template};
use crate::rules::matches;

/// Lists of types and of variables, that every nginx comes with: they say nothing about TLS.
fn is_plain(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    file == "mime.types"
        || file == "fastcgi.conf"
        || file.ends_with("_params")
        || file.ends_with(".load")
        || path.contains("modules-enabled/")
        || path.contains("/modules/")
}

/// The value of each setting with this name, and its line.
fn values<'a>(text: &'a str, wanted: &str) -> Vec<(usize, &'a str)> {
    let lines = text.lines().enumerate();
    let found = lines.flat_map(|(index, line)| {
        let settings = code_of(line).split([';', '{', '}']);
        settings.filter_map(move |setting| {
            let (word, value) = setting.trim().split_once(char::is_whitespace)?;
            let is_it = word.eq_ignore_ascii_case(wanted);
            is_it.then(|| (index + 1, value.trim().trim_matches(['"', '\''])))
        })
    });
    found.collect()
}

/// The certificates that the settings of nginx or Apache name, and their keys.
pub(super) fn certificates(text: &str) -> Vec<(usize, &str)> {
    let words = ["ssl_certificate", "SSLCertificateFile"];
    words.iter().flat_map(|word| values(text, word)).collect()
}

pub(super) fn keys(text: &str) -> Vec<&str> {
    let words = ["ssl_certificate_key", "SSLCertificateKeyFile"];
    let found = words.iter().flat_map(|word| values(text, word));
    found.map(|(_, value)| value).collect()
}

/// Does a list of ciphers of nginx hold the old Diffie-Hellman? Without a list, the default one does.
fn has_dh(text: &str) -> bool {
    let lists = values(text, "ssl_ciphers");
    let is_open = |list: &str| {
        let list = list.to_ascii_uppercase();
        let words = || list.split([':', ',', ' ']);
        let is_removed = |word: &str| {
            let name = word.strip_prefix(['!', '-']);
            name.is_some_and(|name| ["DH", "DHE", "EDH", "KDHE", "KEDH"].contains(&name))
        };
        let starts = [
            "DHE", "EDH", "KDHE", "KEDH", "HIGH", "ALL", "DEFAULT", "MEDIUM",
        ];
        !words().any(is_removed)
            && words().any(|word| starts.iter().any(|start| word.starts_with(start)))
    };
    lists.is_empty() || lists.iter().any(|(_, list)| is_open(list))
}

/// The files that a program reads after this one, each with its line. The prime of the old
/// Diffie-Hellman counts when the settings allow it.
pub(super) fn of(program: &str, text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let has_dh = program == "nginx" && has_dh(text);
    for (index, line) in text.lines().enumerate() {
        let code = code_of(line);
        let mut add = |value: &str| {
            let value = value.trim().trim_matches(['"', '\'']);
            if !value.is_empty() && !is_plain(value) && found.len() < 100 {
                found.push((index + 1, value.to_owned()));
            }
        };
        if program == "nginx" {
            for statement in code.split([';', '{', '}']) {
                match statement.trim().split_once(char::is_whitespace) {
                    Some(("include", value)) => add(value),
                    Some(("ssl_dhparam", value)) if has_dh => add(value),
                    _ => {}
                }
            }
            continue;
        }
        let Some((word, value)) = code.split_once([' ', '\t', '=']) else {
            continue;
        };
        match (program, word.to_ascii_lowercase().as_str()) {
            ("Apache", "include" | "includeoptional") => add(value),
            ("OpenSSH", "include") => value.split_whitespace().for_each(add),
            ("OpenSSL", ".include") => add(value.trim_start_matches(['=', ' '])),
            // A name alone is a snippet of the same file.
            ("Caddy", "import") => {
                let value = value.split_whitespace().next().unwrap_or("");
                if value.contains(['/', '*', '.']) {
                    add(value);
                }
            }
            _ => {}
        }
    }
    found
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Target {
    /// In the folder that was asked for.
    Here,
    /// The folder is there, and no file has this form.
    Nothing,
    Away,
}

/// Is it below `root`? The path is often the one of the server: "/etc/nginx/conf.d/*.conf" is
/// "conf.d/*.conf" next to this file, or next to a folder above it.
pub(super) fn find(file: &Path, root: &Path, value: &str) -> Target {
    if is_template(value) || value.contains(['?', '[', '{', '~', '%']) {
        return Target::Away;
    }
    let names: Vec<&str> = value
        .split('/')
        .filter(|name| !name.is_empty() && *name != ".")
        .collect();
    // "*.conf" alone would be any folder.
    let least = if value.contains('*') { 2 } else { 1 };
    let starts = match value.starts_with('/') {
        true => 0..=names.len().saturating_sub(least),
        false => 0..=0,
    };
    let folder = file.parent().unwrap_or(root);
    let mut best = Target::Away;
    for start in starts {
        let bases = folder.ancestors().take_while(|base| base.starts_with(root));
        for base in bases {
            match expand(base, root, &names[start..]) {
                Target::Here => return Target::Here,
                Target::Nothing => best = Target::Nothing,
                Target::Away => {}
            }
        }
    }
    best
}

fn expand(base: &Path, root: &Path, names: &[&str]) -> Target {
    let Some((last, folders)) = names.split_last() else {
        return Target::Away;
    };
    let mut paths = vec![base.to_owned()];
    for name in folders {
        paths = paths.iter().flat_map(|path| below(path, name)).collect();
    }
    // "../other" can leave the folder.
    paths.retain(|path| {
        path.is_dir() && path.canonicalize().is_ok_and(|path| path.starts_with(root))
    });
    if paths.is_empty() {
        return Target::Away;
    }
    match paths.iter().any(|path| !below(path, last).is_empty()) {
        true => Target::Here,
        false if last.contains('*') => Target::Nothing,
        false => Target::Away,
    }
}

/// What a folder holds with this name, that can have "*".
fn below(folder: &Path, name: &str) -> Vec<PathBuf> {
    if !name.contains('*') {
        let path = folder.join(name);
        return path.exists().then_some(path).into_iter().collect();
    }
    let entries = std::fs::read_dir(folder).into_iter().flatten().flatten();
    entries
        .take(1000)
        .filter(|entry| {
            let found = entry.file_name();
            let found = found.to_string_lossy();
            matches(name, &found) && (!found.starts_with('.') || name.starts_with('.'))
        })
        .map(|entry| entry.path())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_program_has_its_word() {
        let found = |program: &str, text: &str| {
            let found = of(program, text).into_iter();
            found.map(|(_, path)| path).collect::<Vec<_>>().join(" ")
        };
        let nginx = "http { include mime.types; include /etc/nginx/conf.d/*.conf; }\n\
                     # include no.conf;\nssl_dhparam dh.pem;\ninclude fastcgi_params;\n";
        assert_eq!(found("nginx", nginx), "/etc/nginx/conf.d/*.conf dh.pem");
        for (list, has_dh) in [
            ("HIGH:!aNULL", true),
            ("ECDHE+AESGCM:DHE+AESGCM", true),
            ("HIGH:!aNULL:!DH", false),
            ("ECDHE+AESGCM:ECDHE+CHACHA20", false),
        ] {
            let text = format!("{nginx}ssl_ciphers {list};\n");
            assert_eq!(found("nginx", &text).contains("dh.pem"), has_dh, "{list}");
        }
        let site = "ssl_certificate c.pem; ssl_certificate_key \"k.key\";\n";
        assert_eq!(certificates(site), [(1, "c.pem")]);
        assert_eq!(keys(site), ["k.key"]);
        let apache = "IncludeOptional sites-enabled/*.conf\nInclude \"ports.conf\"\n";
        assert_eq!(found("Apache", apache), "sites-enabled/*.conf ports.conf");
        assert_eq!(found("OpenSSH", "Include a.conf b/*\n"), "a.conf b/*");
        assert_eq!(
            found("Caddy", "import sites/*\nimport tls_of_us\n"),
            "sites/*"
        );
        assert_eq!(
            found("OpenSSL", ".include /etc/more.cnf\n"),
            "/etc/more.cnf"
        );
    }
}
