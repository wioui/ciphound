//! Just enough of YAML and TOML: a key, and its value or its list.

use super::code_of;

/// The key of a line, and what follows it. The quotes of the key are taken off.
pub(super) fn entry(line: &str) -> Option<(&str, &str)> {
    let code = code_of(line);
    let code = code.strip_prefix("- ").unwrap_or(code).trim_start();
    let at = code.find([':', '='])?;
    let key = code.get(..at)?.trim().trim_matches(['"', '\'']);
    let value = code.get(at + 1..)?.trim();
    Some((key, value.trim_end_matches(',')))
}

/// The value on the line of a key, or the list on the lines after it, as one text.
pub(super) fn values(lines: &[&str], at: usize, value: &str) -> String {
    let mut found = value.to_owned();
    let is_open = value.starts_with('[') && !value.contains(']');
    if value.is_empty() || is_open {
        for line in lines.iter().skip(at + 1).take(100) {
            let code = code_of(line);
            if code.is_empty() {
                continue;
            }
            let item = code.strip_prefix('-').or(is_open.then_some(code));
            let Some(item) = item else {
                break;
            };
            found.push(' ');
            found.push_str(item.trim());
            if is_open && item.contains(']') {
                break;
            }
        }
    }
    found
        .replace(['[', ']', '"', '\'', ','], " ")
        .trim()
        .to_owned()
}
