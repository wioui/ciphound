//! What to change for a tool of this machine.

use crate::model::{Fix, Judged};
use crate::rules::Rules;

/// The changes for one tool.
pub fn fixes(_port: &Judged, _rules: &Rules) -> Vec<Fix> {
    Vec::new()
}
