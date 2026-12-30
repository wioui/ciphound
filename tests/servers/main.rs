//! ciphound in front of servers that answer as real ones did: `tests/answers`.
//!
//! Nothing here needs a network, and no name, certificate or address is the one of somebody.

mod damaged;
mod fixes;
mod lab;
mod mail;
mod play;
mod products;
mod questions;
mod record;
mod same;
mod saved;

use std::sync::LazyLock;

use ciphound::errors::Result;
use ciphound::judge;
use ciphound::look::server::{self, Target};
use ciphound::model::Report;
use ciphound::rules::Rules;
use jiff::civil::{Date, date};

/// The day of these tests. The certificates of the answers are made for it.
const TODAY: Date = date(2026, 12, 29);

static SERVERS: LazyLock<Vec<play::Server>> = LazyLock::new(play::servers);

/// The rules of the program, where two products also answer for names that only exist here.
static RULES: LazyLock<Rules> = LazyLock::new(|| {
    let mut rules = Rules::load().expect("rules");
    rules.read = TODAY;
    for product in &mut rules.products {
        match product.name.as_str() {
            "Microsoft" => product.hosts.push("*.cloud.example".to_owned()),
            "Cloudflare" => product.hosts.push("*.edge.example".to_owned()),
            _ => {}
        }
    }
    rules
});

/// What ciphound says of a server, and what this server heard.
fn look(server: &play::Server) -> (Result<Report>, play::Heard) {
    let host = server.host.as_str();
    let (network, heard) = play::network(server);
    let target = Target::parse(host).expect(host);
    let seen = server::look(&target, &network);
    let report = seen.map(|seen| judge::report(host, seen, &RULES, TODAY));
    (report, heard)
}

fn ask(host: &str) -> Result<Report> {
    let mut servers = SERVERS.iter();
    look(servers.find(|server| server.host == host).expect(host)).0
}

fn report(host: &str) -> Report {
    ask(host).unwrap_or_else(|error| panic!("{host}: {error}"))
}
