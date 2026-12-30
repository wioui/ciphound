//! Read a place, and return what it uses. Nothing here says if that is good.

pub mod bom;
mod bytes;
pub mod certificate;
pub mod code;
pub mod files;
pub mod machine;
pub mod mail;
pub mod names;
pub mod server;
pub mod ssh;
pub mod tls;

use std::path::Path;

use crate::errors::{CiphoundError, Result};
use crate::model::Found;
use crate::net::Network;
use server::Target;

/// The largest file that is read whole.
pub const LARGEST_FILE: u64 = 8 * 1024 * 1024;

/// Look at what a word names: nothing is this machine, a folder or a file when one exists with
/// this name, and a server if not.
pub fn look(word: Option<&str>, network: &Network) -> Result<Found> {
    let Some(word) = word else {
        return machine::look(network);
    };
    let path = Path::new(word);
    if path.is_dir() {
        return files::look(path, &network.roots);
    }
    if path.is_file() {
        let size = path.metadata().map_or(0, |found| found.len());
        if size > LARGEST_FILE {
            let message = format!("{} is too large to read", crate::clean::text(word, 200));
            return Err(CiphoundError::new("too_large", message, "Give its folder."));
        }
        let text = std::fs::read(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
        return match text {
            Ok(text) if bom::is_bom(&text) => bom::read(word, &text),
            _ => files::look(path, &network.roots),
        };
    }
    let target = Target::parse(word)?;
    let seen = server::look(&target, network)?;
    Ok(Found {
        title: target.to_string(),
        seen,
        ..Found::default()
    })
}
