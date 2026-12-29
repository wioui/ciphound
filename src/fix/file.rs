//! What to change in a file of settings.

use crate::model::{Fix, Judged};
use crate::rules::Rules;

/// The changes for one file.
pub fn fixes(_port: &Judged, _rules: &Rules) -> Vec<Fix> {
    Vec::new()
}
