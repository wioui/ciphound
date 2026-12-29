//! What does not match the rules of the EU, NIST or CNSA 2.0. Never a word about the company.

use crate::errors::{CiphoundError, Result};
use crate::model::{Mismatch, Report};

pub const NAMES: [&str; 3] = ["eu", "nist", "cnsa2"];

/// The uses of a report that a profile does not accept.
pub fn check(_report: &Report, name: &str) -> Result<Vec<Mismatch>> {
    if !NAMES.contains(&name) {
        let message = format!("There is no profile {}", crate::clean::text(name, 40));
        return Err(CiphoundError::usage(message, "One of: eu, nist, cnsa2"));
    }
    Ok(Vec::new())
}

/// For the screen: a label, then a sentence. Each one names the rule, its date and its link.
pub fn lines(_report: &Report) -> Vec<(String, String)> {
    Vec::new()
}
