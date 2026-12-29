//! The CBOM of another tool: CycloneDX 1.6 and 1.7.

use crate::errors::Result;
use crate::model::Found;

/// True for a text that looks like a CycloneDX document.
pub fn is_bom(text: &str) -> bool {
    let start: String = text.chars().take(4096).collect();
    start.contains("\"bomFormat\"") && start.contains("CycloneDX")
}

/// Each entry becomes a use, or a doubt. `name` is the path of the file, as it is shown.
pub fn read(name: &str, _text: &str) -> Result<Found> {
    Ok(Found {
        title: name.to_owned(),
        ..Found::default()
    })
}
