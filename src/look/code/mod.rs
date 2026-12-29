//! Code: Python, JavaScript, TypeScript and Go. Only clear settings.

use std::path::Path;

use crate::model::Seen;

/// True for a file that `read` knows how to read.
pub fn is_code(path: &Path) -> bool {
    let ending = path.extension().and_then(|ending| ending.to_str());
    matches!(
        ending,
        Some("py" | "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "go")
    )
}

/// What a file of code uses, or None when it shows nothing. `name` is its path, as it is shown.
pub fn read(_name: &str, _text: &str) -> Option<Seen> {
    None
}
