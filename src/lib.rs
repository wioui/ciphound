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
pub mod report;
pub mod rules;
pub mod shell;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
