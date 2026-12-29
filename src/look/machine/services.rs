//! The ports that listen on this machine, each one asked like a server.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crate::clean;
use crate::look::server::{self, Target};
use crate::model::Seen;
use crate::net::Network;

const SSH: u16 = 22;
const MOST_PORTS: usize = 12;
const AT_ONCE: usize = 4;
const ALL: Duration = Duration::from_secs(4);
/// Asked first, when there are too many ports.
const USUAL: [u16; 8] = [443, 8443, 993, 995, 465, 636, 6443, 9443];

/// A port, the address to reach it from here, and the program when it is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    pub port: u16,
    pub host: String,
    pub program: Option<String>,
    /// Its process, to find the application that it is a part of.
    pub pid: Option<u32>,
}

pub fn listening() -> Vec<Port> {
    let mut ports = vec![Port {
        port: SSH,
        host: "127.0.0.1".to_owned(),
        program: None,
        pid: None,
    }];
    let mut found = system_ports();
    // IPv4 before IPv6 for the same port.
    found.sort_by_key(|it| {
        let rank = USUAL.iter().position(|usual| *usual == it.port);
        (rank.unwrap_or(USUAL.len()), it.port, it.host.contains(':'))
    });
    for port in found {
        match ports.iter_mut().find(|old| old.port == port.port) {
            Some(old) if old.program.is_none() => {
                (old.program, old.pid) = (port.program, port.pid);
            }
            Some(_) => {}
            None => ports.push(port),
        }
    }
    ports.truncate(MOST_PORTS);
    ports
}

#[cfg(not(target_os = "linux"))]
fn system_ports() -> Vec<Port> {
    let output = std::process::Command::new("/usr/sbin/lsof")
        .args(["-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"])
        .env_clear()
        .current_dir("/")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output();
    match output {
        Ok(output) => read_lsof(&String::from_utf8_lossy(&output.stdout), std::process::id()),
        Err(_) => Vec::new(),
    }
}

/// Lines such as `p501`, `cnginx` and `n*:8443`.
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn read_lsof(text: &str, own: u32) -> Vec<Port> {
    let mut ports = Vec::new();
    let (mut is_own, mut program, mut pid) = (false, None, None);
    for line in text.lines().take(10_000) {
        let mut letters = line.chars();
        let kind = letters.next();
        let rest = letters.as_str();
        match kind {
            Some('p') => {
                pid = rest.parse().ok();
                (is_own, program) = (pid == Some(own), None);
            }
            Some('c') => program = Some(clean::text(rest, 40)),
            Some('n') if !is_own => {
                let Some((address, port)) = rest.rsplit_once(':') else {
                    continue;
                };
                let Ok(port) = port.parse() else {
                    continue;
                };
                let address = address.trim_start_matches('[').trim_end_matches(']');
                let host = match address.parse::<std::net::IpAddr>() {
                    Ok(address) if address.is_loopback() || address.is_unspecified() => {
                        match address.is_ipv4() {
                            true => "127.0.0.1".to_owned(),
                            false => "::1".to_owned(),
                        }
                    }
                    Ok(address) => address.to_string(),
                    Err(_) if address == "*" => "127.0.0.1".to_owned(),
                    Err(_) => continue,
                };
                ports.push(Port {
                    port,
                    host,
                    program: program.clone(),
                    pid,
                });
            }
            _ => {}
        }
    }
    ports
}

#[cfg(target_os = "linux")]
fn system_ports() -> Vec<Port> {
    use std::io::Read;
    let mut ports = Vec::new();
    for (file, host) in [("/proc/net/tcp", "127.0.0.1"), ("/proc/net/tcp6", "::1")] {
        let mut text = String::new();
        let Ok(opened) = std::fs::File::open(file) else {
            continue;
        };
        if opened.take(1 << 20).read_to_string(&mut text).is_err() {
            continue;
        }
        for line in text.lines().skip(1) {
            let mut words = line.split_whitespace().skip(1);
            let (Some(local), Some(_), Some("0A")) = (words.next(), words.next(), words.next())
            else {
                continue;
            };
            let port = local.rsplit_once(':').map(|(_, port)| port);
            if let Some(Ok(port)) = port.map(|port| u16::from_str_radix(port, 16)) {
                ports.push(Port {
                    port,
                    host: host.to_owned(),
                    program: None,
                    pid: None,
                });
            }
        }
    }
    ports
}

/// What answers TLS or SSH. The others are skipped, and so is what is too slow.
pub fn ask(ports: &[Port], network: &Network) -> Vec<Seen> {
    let mut network = network.clone();
    network.patience = Duration::from_secs(1);
    network.total = Duration::from_secs(3);
    network.guess = Duration::from_secs(1);
    let end = Instant::now() + ALL;
    let queue: VecDeque<(usize, Port)> = ports.iter().cloned().enumerate().collect();
    let queue = Arc::new(Mutex::new(queue));
    let (tell, told) = mpsc::channel();
    for _ in 0..AT_ONCE.min(ports.len()) {
        let (queue, tell, network) = (Arc::clone(&queue), tell.clone(), network.clone());
        // Not waited for: a slow port must not keep the report.
        thread::spawn(move || {
            while Instant::now() < end {
                let next = queue.lock().ok().and_then(|mut queue| queue.pop_front());
                let Some((at, port)) = next else {
                    break;
                };
                let target = Target {
                    host: port.host.clone(),
                    port: Some(port.port),
                };
                if let Ok(seen) = server::look(&target, &network) {
                    let holder = port.pid.and_then(holder);
                    let _ = tell.send((at, local(seen, port.program, holder)));
                }
            }
        });
    }
    drop(tell);
    let mut found = Vec::new();
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        match told.recv_timeout(left) {
            Ok(seen) => found.push(seen),
            Err(_) => break,
        }
    }
    found.sort_by_key(|(at, _)| *at);
    found.into_iter().flat_map(|(_, seen)| seen).collect()
}

/// The application or the system that a process is a part of: nobody else changes it.
#[cfg(target_os = "macos")]
fn holder(pid: u32) -> Option<String> {
    let output = std::process::Command::new("/bin/ps")
        .args(["-o", "comm=", "-p", &pid.to_string()])
        .env_clear()
        .current_dir("/")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    part_of(String::from_utf8_lossy(&output.stdout).trim())
}

#[cfg(not(target_os = "macos"))]
fn holder(_pid: u32) -> Option<String> {
    None
}

/// "OrbStack" for a program in `/Applications/OrbStack.app`, and "Apple" for one of macOS.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn part_of(path: &str) -> Option<String> {
    let sealed = [
        "/System/",
        "/usr/libexec/",
        "/usr/sbin/",
        "/usr/bin/",
        "/sbin/",
    ];
    if sealed.iter().any(|folder| path.starts_with(folder)) {
        return Some("Apple".to_owned());
    }
    let mut folders = path.split('/');
    let app = folders.find_map(|folder| folder.strip_suffix(".app"))?;
    let name = clean::text(app, 40);
    (!name.is_empty()).then_some(name)
}

fn local(mut seen: Vec<Seen>, program: Option<String>, holder: Option<String>) -> Vec<Seen> {
    for port in &mut seen {
        port.program = program.clone().or(port.program.take());
        port.holder.clone_from(&holder);
        for found in &mut port.uses {
            // We asked an address of this machine: the name cannot match.
            if let Some(certificate) = &mut found.certificate {
                certificate.has_wrong_name = false;
            }
        }
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ports_of_lsof() {
        let text = "p7\ncciphound\nf3\nn127.0.0.1:5000\np8\ncnginx\nn*:8443\nn[::1]:80\nnbad\n";
        let found: Vec<(u16, String)> = read_lsof(text, 7)
            .into_iter()
            .map(|it| (it.port, it.host))
            .collect();
        let expected = [(8443, "127.0.0.1".to_owned()), (80, "::1".to_owned())];
        assert_eq!(found, expected);
    }

    #[test]
    fn a_part_of_an_application() {
        for (path, expected) in [
            (
                "/Applications/Shop.app/Contents/Frameworks/Shop Helper.app/Contents/MacOS/Shop Helper",
                Some("Shop"),
            ),
            ("/usr/libexec/rapportd", Some("Apple")),
            ("/opt/homebrew/bin/nginx", None),
            ("", None),
        ] {
            assert_eq!(part_of(path).as_deref(), expected, "{path}");
        }
    }
}
