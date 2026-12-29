//! The answer as one HTML file that loads nothing.

use crate::model::Report;
use crate::rules::Rules;

pub fn render(_report: &Report, _rules: &Rules) -> String {
    String::new()
}
