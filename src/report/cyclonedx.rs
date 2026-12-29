//! The answer as a CBOM: CycloneDX 1.7, or 1.6 when asked.

use crate::model::Report;
use crate::rules::Rules;

/// The versions that ciphound can write.
pub const VERSIONS: [&str; 2] = ["1.7", "1.6"];

pub fn render(_report: &Report, _rules: &Rules, _version: &str) -> String {
    String::new()
}
