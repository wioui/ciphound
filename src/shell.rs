//! Words of a shell.

/// One word, safe to paste in a shell.
pub fn quote(text: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "@%+=:,./-_".contains(c);
    if text.is_empty() {
        "''".to_owned()
    } else if text.chars().all(safe) {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', "'\"'\"'"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_stays_one_word() {
        assert_eq!(quote("example.com:22"), "example.com:22");
        assert_eq!(quote("[2001:db8::1]:22"), "'[2001:db8::1]:22'");
        assert_eq!(quote("it's; id"), "'it'\"'\"'s; id'");
        assert_eq!(quote(""), "''");
    }
}
