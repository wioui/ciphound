//! The probe of the website. It runs in a container and looks at one address, on port 443.
//!
//! The Worker resolves the name once and gives the address. The probe connects there and nowhere
//! else. It trusts neither the Worker nor the visitor: it checks the name and the address again.
//!
//! ```text
//! GET  /health  →  ok
//! POST /look    {"host": "example.com", "address": "..."}
//!               200 {"json": <report>, "html": "..."}
//!               200 {"error": <error of the look>}
//!               400 {"error": {"code": "refused", "message": "...", "next": "..."}}
//!               503 the same, when too many looks run
//! ```
//!
//! In the container of the Worker, only the Worker can reach it. On another host anybody can: then
//! `PROBE_KEY` holds a secret, and a look needs `Authorization: Bearer` with it.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ciphound::look::server::{self, Target};
use ciphound::net::Network;
use ciphound::report::{data, html};
use ciphound::rules::Rules;
use ciphound::{clean, judge};
use serde_json::{Value, json};

const SITE: u16 = 443;
const HEAD: usize = 8 * 1024;
const BODY: usize = 4 * 1024;
/// Looks at the same time: each one opens connections.
const AT_ONCE: usize = 16;
/// Requests at the same time. The looks do not take all the room: `/health` must still answer, or
/// the Worker thinks that the probe is dead.
const REQUESTS: usize = 64;
/// Reading a request, and the look after it, stay under 20 seconds together.
const READING: Duration = Duration::from_secs(4);
const LOOKING: Duration = Duration::from_secs(14);
const WRITING: Duration = Duration::from_secs(2);

/// What every request needs.
struct Probe {
    rules: Rules,
    /// The secret that a look must bring, when there is one.
    key: Option<String>,
    /// One more count for each look that runs, also when it ends in a panic.
    looks: Arc<()>,
}

impl Probe {
    /// True without a key to ask for, or with the right one.
    fn opens(&self, given: &str) -> bool {
        let Some(key) = &self.key else {
            return true;
        };
        // Every byte is compared: the time must not tell where the first wrong one is.
        let wrong = key
            .bytes()
            .zip(given.bytes())
            .fold(0, |all, (a, b)| all | (a ^ b));
        key.len() == given.len() && wrong == 0
    }
}

fn main() -> io::Result<()> {
    let port = std::env::var("PORT").ok().and_then(|it| it.parse().ok());
    let listener = TcpListener::bind(("0.0.0.0", port.unwrap_or(8080)))?;
    let probe = Arc::new(Probe {
        rules: Rules::load().map_err(io::Error::other)?,
        key: std::env::var("PROBE_KEY")
            .ok()
            .filter(|key| !key.is_empty()),
        looks: Arc::new(()),
    });
    eprintln!("ciphound-probe listens on {}", listener.local_addr()?);
    // One count for each thread that lives, also when it ends in a panic.
    let busy = Arc::new(());
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            thread::sleep(Duration::from_millis(100));
            continue;
        };
        if Arc::strong_count(&busy) > REQUESTS {
            continue;
        }
        let (probe, slot) = (Arc::clone(&probe), Arc::clone(&busy));
        // Without a new thread, the connection is closed, and the probe goes on.
        let _ = thread::Builder::new().spawn(move || {
            let _ = serve(stream, &probe);
            drop(slot);
        });
    }
    Ok(())
}

struct Request {
    method: String,
    path: String,
    /// What follows "Authorization: Bearer".
    key: String,
    body: Vec<u8>,
}

/// One request, one answer, and the connection ends.
fn serve(mut stream: TcpStream, probe: &Probe) -> io::Result<()> {
    stream.set_write_timeout(Some(WRITING))?;
    let request = read_request(&mut stream, Instant::now() + READING);
    let mut kind = "application/json";
    let (status, body) = match request {
        Ok(request) => match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/health") => {
                kind = "text/plain";
                ("200 OK", "ok".to_owned())
            }
            ("POST", "/look") if !probe.opens(&request.key) => (
                "401 Unauthorized",
                refused(
                    "The key of the probe is missing or wrong",
                    "Send it: Authorization: Bearer, then the key",
                ),
            ),
            ("POST", "/look") => take_turn(&request.body, probe),
            _ => (
                "404 Not Found",
                refused("There is nothing here", "Use POST /look"),
            ),
        },
        Err(why) => refused_request(why),
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )?;
    stream.shutdown(Shutdown::Write)?;
    // Closing with unread bytes can lose the answer. Read a little of them.
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
    let _ = stream.read(&mut [0; HEAD]);
    Ok(())
}

fn read_request(stream: &mut TcpStream, until: Instant) -> Result<Request, &'static str> {
    let mut bytes = Vec::new();
    let end = loop {
        if let Some(at) = bytes.windows(4).position(|four| four == b"\r\n\r\n") {
            break at;
        }
        if bytes.len() >= HEAD {
            return Err("The head of the request is too long");
        }
        read_more(stream, &mut bytes, until)?;
    };
    let head = std::str::from_utf8(&bytes[..end]).map_err(|_| "The request is not text")?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let method = first.next().unwrap_or_default().to_owned();
    let path = first.next().unwrap_or_default().to_owned();
    let mut length = 0;
    let mut key = String::new();
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("The request must say its length");
        }
        if name.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse().map_err(|_| "The length is wrong")?;
        }
        if name.eq_ignore_ascii_case("authorization") {
            let given = value.trim().strip_prefix("Bearer ");
            key = given.unwrap_or_default().trim().to_owned();
        }
    }
    if length > BODY {
        return Err("The request is too large");
    }
    let mut body = bytes.split_off(end + 4);
    while body.len() < length {
        read_more(stream, &mut body, until)?;
    }
    body.truncate(length);
    Ok(Request {
        method,
        path,
        key,
        body,
    })
}

/// More bytes, before the end of the time for the whole request.
fn read_more(
    stream: &mut TcpStream,
    bytes: &mut Vec<u8>,
    until: Instant,
) -> Result<(), &'static str> {
    const LATE: &str = "The request did not come in time";
    let left = until.checked_duration_since(Instant::now());
    let left = left.filter(|left| !left.is_zero()).ok_or(LATE)?;
    stream.set_read_timeout(Some(left)).map_err(|_| LATE)?;
    let mut buffer = [0; 1024];
    match stream.read(&mut buffer) {
        Ok(0) | Err(_) => Err(LATE),
        Ok(size) => {
            bytes.extend_from_slice(&buffer[..size]);
            Ok(())
        }
    }
}

fn refused(message: &str, next: &str) -> String {
    data::to_json(&json!({"error": {"code": "refused", "message": message, "next": next}}))
}

fn refused_request(why: &str) -> (&'static str, String) {
    let next = "Send {\"host\": \"example.com\", \"address\": \"a public address\"}";
    ("400 Bad Request", refused(why, next))
}

/// The name and the address of a request, only when both can be looked at.
fn asked(body: &[u8]) -> Result<(String, IpAddr), &'static str> {
    let body: Value = serde_json::from_slice(body).map_err(|_| "The body is not JSON")?;
    let word = |key: &str| body.get(key).and_then(Value::as_str);
    let host = word("host").ok_or("There is no host")?.to_ascii_lowercase();
    // An address as a host would be connected to without asking the resolver.
    let is_name = clean::is_host(&host) && host.contains('.') && !host.ends_with('.');
    if !is_name || host.parse::<IpAddr>().is_ok() {
        return Err("The host is not the name of a site");
    }
    let address = word("address").ok_or("There is no address")?;
    let address: IpAddr = address.parse().map_err(|_| "The address is wrong")?;
    if !is_public(address) {
        return Err("The address is not public");
    }
    Ok((host, address))
}

/// A network that knows one address and one port.
fn only(address: IpAddr) -> Network {
    let allowed = SocketAddr::new(address, SITE);
    Network {
        resolver: Arc::new(move |_, _| Ok(vec![allowed])),
        connector: Arc::new(move |to, time| match *to == allowed {
            true => TcpStream::connect_timeout(to, time),
            false => Err(io::ErrorKind::PermissionDenied.into()),
        }),
        total: LOOKING,
        ..Network::default()
    }
}

/// A look, when there is room for one more.
fn take_turn(body: &[u8], probe: &Probe) -> (&'static str, String) {
    let _turn = Arc::clone(&probe.looks);
    // The probe holds one itself.
    if Arc::strong_count(&probe.looks) > AT_ONCE + 1 {
        let next = "Ask again in a minute";
        return (
            "503 Service Unavailable",
            refused("The probe is busy", next),
        );
    }
    look(body, &probe.rules)
}

fn look(body: &[u8], rules: &Rules) -> (&'static str, String) {
    let (host, address) = match asked(body) {
        Ok(asked) => asked,
        Err(why) => return refused_request(why),
    };
    let target = Target {
        host: host.clone(),
        port: Some(SITE),
    };
    let answer = match server::look(&target, &only(address)) {
        Ok(seen) => {
            let today = jiff::ZonedDateTime::now().date();
            let report = judge::report(&host, seen, rules, today);
            json!({
                "json": data::to_dict(&report, rules),
                "html": html::render(&report, rules),
            })
        }
        Err(error) => json!({"error": data::error_dict(&error)}),
    };
    ("200 OK", data::to_json(&answer))
}

/// True only for an address of the open Internet.
fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => is_public_v6(address),
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    let is_refused = match a {
        // This network, private, loopback, then multicast, reserved and broadcast.
        0 | 10 | 127 | 224.. => true,
        // Carrier NAT.
        100 => (64..128).contains(&b),
        // Link-local.
        169 => b == 254,
        172 => (16..32).contains(&b),
        // Private, protocol assignments, documentation, old 6to4 relays.
        192 => b == 168 || (b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99),
        // Benchmarks and documentation.
        198 => b == 18 || b == 19 || (b == 51 && c == 100),
        203 => b == 0 && c == 113,
        _ => false,
    };
    !is_refused
}

/// Only global unicast, 2000::/3. That leaves out loopback, link-local, unique local, multicast,
/// and every form that carries an IPv4 address in front of it, such as ::ffff:10.0.0.1.
fn is_public_v6(address: Ipv6Addr) -> bool {
    let [first, second, ..] = address.segments();
    let is_global = first & 0xe000 == 0x2000;
    // Teredo and other protocol assignments, 6to4, and the two documentation ranges.
    let is_special = (first == 0x2001 && (second < 0x0200 || second == 0x0db8))
        || first == 0x2002
        || (first == 0x3fff && second < 0x1000);
    is_global && !is_special
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_probe_says_so_and_still_answers_health() {
        let probe = Probe {
            rules: Rules::load().expect("the rules"),
            key: None,
            looks: Arc::new(()),
        };
        let body = br#"{"host": "example.com", "address": "10.0.0.1"}"#;
        assert_eq!(take_turn(body, &probe).0, "400 Bad Request");
        let turns: Vec<_> = (0..AT_ONCE).map(|_| Arc::clone(&probe.looks)).collect();
        assert_eq!(take_turn(body, &probe).0, "503 Service Unavailable");
        const { assert!(REQUESTS > 2 * AT_ONCE) };
        drop(turns);
        assert_eq!(take_turn(body, &probe).0, "400 Bad Request");
    }

    #[test]
    fn only_public_addresses() {
        for (kind, address) in [
            ("this network", "0.0.0.0"),
            ("this network", "0.1.2.3"),
            ("loopback", "127.0.0.1"),
            ("loopback", "127.255.255.254"),
            ("private", "10.1.2.3"),
            ("private", "172.16.0.1"),
            ("private", "172.31.255.255"),
            ("private", "192.168.1.1"),
            ("link-local", "169.254.169.254"),
            ("carrier NAT", "100.64.0.1"),
            ("carrier NAT", "100.127.255.255"),
            ("multicast", "224.0.0.1"),
            ("reserved", "240.0.0.1"),
            ("broadcast", "255.255.255.255"),
            ("documentation", "192.0.2.1"),
            ("documentation", "198.51.100.1"),
            ("documentation", "203.0.113.1"),
            ("benchmarks", "198.18.0.1"),
            ("protocol assignments", "192.0.0.1"),
            ("unspecified", "::"),
            ("loopback", "::1"),
            ("link-local", "fe80::1"),
            ("unique local", "fc00::1"),
            ("unique local", "fd12::1"),
            ("multicast", "ff02::1"),
            ("documentation", "2001:db8::1"),
            ("documentation", "3fff::1"),
            ("Teredo", "2001::1"),
            ("6to4", "2002:a00:1::1"),
            ("NAT64", "64:ff9b::a00:1"),
            ("NAT64", "64:ff9b::5db8:d822"),
            ("IPv4-mapped", "::ffff:127.0.0.1"),
            ("IPv4-mapped", "::ffff:10.0.0.1"),
            ("IPv4-mapped", "::ffff:93.184.216.34"),
        ] {
            let address: IpAddr = address.parse().expect("an address");
            assert!(!is_public(address), "{kind}: {address}");
        }
        for address in [
            "93.184.216.34",
            "1.1.1.1",
            "172.32.0.1",
            "100.128.0.1",
            "192.0.1.1",
            "2606:4700::1111",
            "2a00:1450:4007::200e",
        ] {
            let address: IpAddr = address.parse().expect("an address");
            assert!(is_public(address), "{address}");
        }
    }
}
