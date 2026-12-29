//! The files of a project: settings first, then code.

use std::path::Path;

use crate::errors::Result;
use crate::model::Found;

/// Read a folder, or one file.
pub fn look(path: &Path) -> Result<Found> {
    Ok(Found {
        title: path.display().to_string(),
        ..Found::default()
    })
}
