//! Where do we use this algorithm, and how do we fix it?

pub mod clean;
pub mod cli;
pub mod console;
pub mod errors;
pub mod fix;
pub mod judge;
pub mod look;
pub mod model;
pub mod net;
pub mod profile;
pub mod report;
pub mod rules;
pub mod shell;
pub mod without;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Look at a place, and say what its uses are worth today. No place is this machine.
pub fn report(
    place: Option<&str>,
    rules: &rules::Rules,
    network: &net::Network,
    today: jiff::civil::Date,
) -> errors::Result<model::Report> {
    let found = look::look(place, network)?;
    let mut report = judge::report(place.unwrap_or(""), found.seen, rules, today);
    report.title = found.title;
    report.notes = found.notes;
    report.read = found.read;
    report.test_files = found.tests.files;
    let tests = found.tests.seen.into_iter();
    report.tests = tests.map(|seen| judge::judge(seen, rules)).collect();
    report.notes.extend(report::words::about_tests(&report));
    Ok(report)
}
