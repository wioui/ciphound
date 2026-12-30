//! This machine: what its tools offer, and what its services answer.

mod hello;
mod services;
mod settings;
mod system;

use std::ffi::{CStr, OsString, c_char};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::errors::Result;
use crate::look::ssh::{self, Offer};
use crate::look::{files, names};
use crate::model::{Found, NotRead, Origin, Place, Role, Seen, Service, Standing, Subject, Use};
use crate::net::{Network, a_few_at_once};
use crate::{VERSION, clean};

const TOOLS: [&str; 6] = ["ssh", "git", "curl", "python3", "node", "openssl"];
/// Different programs with one name.
const MOST_OF_A_NAME: usize = 4;
const PATIENCE: Duration = Duration::from_secs(3);
const ALL_TOOLS: Duration = Duration::from_millis(4500);

const SIGKILL: i32 = 9;

unsafe extern "C" {
    fn geteuid() -> u32;
    fn getpwuid(uid: u32) -> *const Passwd;
    fn kill(pid: i32, signal: i32) -> i32;
}

/// The start of `struct passwd`: `ssh` reads the folder written there, and not `HOME`.
#[repr(C)]
struct Passwd {
    name: *const c_char,
    password: *const c_char,
    uid: u32,
    gid: u32,
    #[cfg(not(target_os = "linux"))]
    change: i64,
    #[cfg(not(target_os = "linux"))]
    class: *const c_char,
    gecos: *const c_char,
    home: *const c_char,
}

fn home_of(uid: u32) -> Option<PathBuf> {
    // SAFETY: the system gives a whole entry or nothing, and nobody else asks at the same time.
    let home = unsafe {
        let entry = getpwuid(uid);
        if entry.is_null() || (*entry).home.is_null() {
            return None;
        }
        CStr::from_ptr((*entry).home)
    };
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(home.to_bytes())))
}

/// The blocks of the settings of `ssh` that name a server.
fn of_some_servers(path: &Path) -> Option<Seen> {
    let mut text = String::new();
    let file = std::fs::File::open(path).ok()?;
    file.take(256 * 1024).read_to_string(&mut text).ok()?;
    files::of_some_servers(&clean::text(&path.to_string_lossy(), 300), &text)
}

struct Tool {
    name: &'static str,
    path: PathBuf,
    /// The one that the terminal starts.
    is_first: bool,
}

/// Ask the tools and the services of this machine. Nothing leaves it.
pub fn look(network: &Network) -> Result<Found> {
    // SAFETY: it only returns a number.
    let uid = unsafe { geteuid() };
    // Before the tools: they open ports of their own.
    let ports = services::listening();
    let (mut tools, services) = thread::scope(|scope| {
        let services = scope.spawn(|| services::ask(&ports, network));
        let tools = match uid {
            0 => Vec::new(),
            _ => ask_tools(uid),
        };
        (tools, services.join().unwrap_or_default())
    });
    let mut notes = system::notes(&tools, &services);
    notes.truncate(4);
    tools.extend(services);
    let settings = home_of(uid).map(|home| home.join(".ssh/config"));
    tools.extend(
        settings
            .filter(|_| uid != 0)
            .and_then(|file| of_some_servers(&file)),
    );
    let other = if uid == 0 {
        let reason = "ciphound does not start a tool as root";
        Some((Subject::Tool, reason, "Run it as yourself"))
    } else {
        let next = "sudo shows them: it then asks the services, and no tool";
        Some((Subject::Others, "ciphound is not root", next))
    };
    if let Some((what, reason, next)) = other {
        if tools.is_empty() {
            tools.push(empty(Path::new("this machine"), None, Service::Other));
        }
        let place = match what {
            Subject::Others => Place::file(&system::title().replacen('T', "t", 1), 0),
            _ => Place::file("this machine", 0),
        };
        if let Some(first) = tools.first_mut() {
            first.not_read.push(NotRead {
                place,
                what,
                reason: reason.to_owned(),
                next: next.to_owned(),
            });
        }
    }
    Ok(Found {
        title: system::title().to_owned(),
        seen: tools,
        notes,
        ..Found::default()
    })
}

/// The folders of `PATH`. A relative one could be in a project.
fn folders() -> Vec<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .filter(|folder| folder.is_absolute())
        .collect()
}

fn find_tools() -> Vec<Tool> {
    let mut tools = Vec::new();
    let folders = folders();
    for name in TOOLS {
        let mut real = Vec::new();
        for folder in &folders {
            let path = folder.join(name);
            let is_program = path
                .metadata()
                .is_ok_and(|it| it.is_file() && it.permissions().mode() & 0o111 != 0);
            let Ok(target) = path.canonicalize() else {
                continue;
            };
            if is_program && !real.contains(&target) && real.len() < MOST_OF_A_NAME {
                tools.push(Tool {
                    name,
                    path,
                    is_first: real.is_empty(),
                });
                real.push(target);
            }
        }
    }
    tools
}

fn ask_tools(uid: u32) -> Vec<Seen> {
    let tools = find_tools();
    let home = home_of(uid);
    let end = Instant::now() + ALL_TOOLS;
    let seen = a_few_at_once(&tools, 8, |tool| match tool.name {
        "ssh" => ask_ssh(tool, home.as_deref(), end),
        _ => ask_tls(tool, end),
    });
    let mut seen: Vec<(bool, Seen)> = tools
        .iter()
        .zip(seen)
        .filter_map(|(tool, seen)| Some((!tool.is_first, seen?)))
        .collect();
    // The ones of the terminal first.
    seen.sort_by_key(|(is_other, _)| *is_other);
    seen.into_iter().map(|(_, seen)| seen).collect()
}

fn empty(path: &Path, program: Option<&str>, service: Service) -> Seen {
    Seen {
        origin: Origin::Tool,
        program: program.map(str::to_owned),
        holder: None,
        service,
        place: Place::file(&clean::text(&path.display().to_string(), 300), 0),
        greeting: None,
        cuts_browsers: Vec::new(),
        prefers_old: Vec::new(),
        uses: Vec::new(),
        not_read: Vec::new(),
    }
}

fn unread(seen: &mut Seen, reason: &str, next: &str) {
    seen.not_read.push(NotRead {
        place: seen.place.clone(),
        what: Subject::Tool,
        reason: reason.to_owned(),
        next: next.to_owned(),
    });
}

/// On a Mac, these two open a window when the developer tools are not there.
fn opens_a_window(tool: &Tool) -> bool {
    cfg!(target_os = "macos")
        && ["/usr/bin/git", "/usr/bin/python3"].contains(&tool.path.to_string_lossy().as_ref())
        && !Path::new("/Library/Developer/CommandLineTools").exists()
        && !Path::new("/Applications/Xcode.app").exists()
}

/// Nothing of the environment that could take the tool elsewhere, or make it run something.
fn command(path: &Path) -> Command {
    let mut command = Command::new(path);
    command.env_clear();
    if let Ok(folders) = std::env::join_paths(folders()) {
        command.env("PATH", folders);
    }
    for name in ["HOME", "USER", "LANG"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    let empty = Path::new("/var/empty");
    command.current_dir(if empty.is_dir() {
        empty
    } else {
        Path::new("/")
    });
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // A group of its own, so that `stop` also ends what the tool starts.
    command.process_group(0);
    command
}

/// End the tool and what it started: `git` has a helper for https.
fn stop(child: &mut Child) {
    if let Ok(group) = i32::try_from(child.id())
        && group > 1
    {
        // SAFETY: this child leads the group, and nobody waited for it yet: the number is its own.
        unsafe {
            kill(-group, SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn arguments(name: &str, port: u16) -> Vec<OsString> {
    let address = format!("127.0.0.1:{port}");
    let url = format!("https://{address}/");
    let words: Vec<String> = match name {
        "ssh" => {
            let mut words = vec!["-o", "HostName=127.0.0.1", "-p"]
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            words.push(port.to_string());
            for option in [
                "BatchMode=yes",
                // No name is asked on the network: only 127.0.0.1 is reached.
                "CanonicalizeHostname=no",
                "ProxyCommand=none",
                "KnownHostsCommand=none",
                "ControlPath=none",
                "ControlMaster=no",
                "IdentityAgent=none",
                "PKCS11Provider=none",
                "UserKnownHostsFile=/dev/null",
                "StrictHostKeyChecking=no",
                "ConnectTimeout=3",
            ] {
                words.extend(["-o".to_owned(), option.to_owned()]);
            }
            words.push(settings::HOST.to_owned());
            words
        }
        "curl" => ["-q", "-s", "-k", "--noproxy", "*", "--max-time", "3", &url]
            .map(str::to_owned)
            .to_vec(),
        "git" => [
            "-c",
            "http.proxy=",
            "-c",
            "http.sslVerify=false",
            // A rule that rewrites addresses must not make it start `ssh`.
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "-c",
            "credential.helper=",
            // The longest rule wins: this address stays this address, whatever the settings say.
            "-c",
            &format!("url.{url}.insteadOf={url}"),
            "ls-remote",
            &format!("{url}x.git"),
        ]
        .map(str::to_owned)
        .to_vec(),
        "python3" => {
            let script = format!(
                "import socket,ssl;ssl.create_default_context().wrap_socket(\
                 socket.create_connection(('127.0.0.1',{port}),3),server_hostname='localhost')"
            );
            vec!["-I".to_owned(), "-S".to_owned(), "-c".to_owned(), script]
        }
        "node" => vec![
            "-e".to_owned(),
            format!("require('tls').connect({port},'127.0.0.1').on('error',()=>{{}})"),
        ],
        _ => ["s_client", "-connect", &address]
            .map(str::to_owned)
            .to_vec(),
    };
    words.into_iter().map(OsString::from).collect()
}

/// Wait for the tool to connect. None when it stopped or the time is over.
fn accept(listener: &TcpListener, child: &mut Child, until: Instant) -> Option<TcpStream> {
    let mut has_stopped = false;
    while Instant::now() < until {
        match listener.accept() {
            Ok((stream, _)) => return Some(stream),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(_) => return None,
        }
        // One more look after it stopped: the connection can still wait there.
        if has_stopped {
            return None;
        }
        has_stopped = !matches!(child.try_wait(), Ok(None));
        thread::sleep(Duration::from_millis(5));
    }
    None
}

/// Start the tool, let it connect, and read its first message until `read` understands it.
fn listen<T>(
    tool: &Tool,
    hello: &[u8],
    end: Instant,
    read: impl Fn(&[u8]) -> Option<T>,
) -> Option<T> {
    let listener = TcpListener::bind("127.0.0.1:0").ok()?;
    listener.set_nonblocking(true).ok()?;
    let port = listener.local_addr().ok()?.port();
    let mut command = command(&tool.path);
    command.args(arguments(tool.name, port));
    if tool.name == "git" {
        command.envs([
            ("GIT_TERMINAL_PROMPT", "0"),
            ("NO_PROXY", "*"),
            ("no_proxy", "*"),
        ]);
    }
    let until = end.min(Instant::now() + PATIENCE);
    let mut child = command.spawn().ok()?;
    let found = accept(&listener, &mut child, until).and_then(|mut stream| {
        stream.set_nonblocking(false).ok()?;
        stream.write_all(hello).ok()?;
        let mut bytes = Vec::new();
        let mut buffer = [0; 4096];
        while bytes.len() <= hello::LARGEST {
            let left = until.checked_duration_since(Instant::now())?;
            stream
                .set_read_timeout(Some(left.max(Duration::from_millis(1))))
                .ok()?;
            let size = stream.read(&mut buffer).ok().filter(|size| *size > 0)?;
            bytes.extend(buffer.iter().take(size));
            if let Some(found) = read(&bytes) {
                return Some(found);
            }
        }
        None
    });
    stop(&mut child);
    found
}

fn as_use(
    place: &Place,
    (algorithm, role): (String, Role),
    written: &str,
    standing: Standing,
) -> Use {
    Use {
        algorithm,
        written: written.to_owned(),
        role,
        place: place.clone(),
        standing,
        certificate: None,
    }
}

/// The `ssh_config` of the system that this program was built to read.
fn system_settings(path: &Path) -> PathBuf {
    let usual = PathBuf::from("/etc/ssh/ssh_config");
    let Ok(file) = std::fs::File::open(path) else {
        return usual;
    };
    let mut bytes = Vec::new();
    if file.take(32 << 20).read_to_end(&mut bytes).is_err() {
        return usual;
    }
    let found = bytes
        .split(|byte| *byte == 0)
        .find(|text| text.starts_with(b"/") && text.ends_with(b"/ssh_config") && text.len() < 512);
    found.map_or(usual, |text| {
        PathBuf::from(std::ffi::OsStr::from_bytes(text))
    })
}

fn ask_ssh(tool: &Tool, home: Option<&Path>, end: Instant) -> Seen {
    const NEXT: &str = "ssh -G any-server shows what it uses, and runs that command";
    let mut seen = empty(&tool.path, Some(tool.name), Service::Ssh);
    let system = [system_settings(&tool.path)];
    let Some(home) = home else {
        unread(&mut seen, "the folder of its settings is not known", NEXT);
        return seen;
    };
    let settings = settings::read(home, &system);
    // `HOME` can name another folder: what it holds must not run either.
    let other = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|other| other != home)
        .and_then(|other| settings::read(&other, &system).danger);
    if let Some(danger) = settings.danger.or(other) {
        unread(&mut seen, &danger, NEXT);
        return seen;
    }
    let hello = format!("SSH-2.0-ciphound_{VERSION}\r\n");
    let answer = listen(tool, hello.as_bytes(), end, ssh::read_answer);
    let Some(ssh::Answer::Offer(offer)) = answer else {
        let next = "Start it yourself with -v, and read what it says";
        unread(&mut seen, "it sent nothing that ciphound can read", next);
        return seen;
    };
    seen.uses = ssh_uses(&seen.place, &offer);
    seen.greeting = Some(offer.greeting);
    match settings.key_exchanges {
        Some(line) if !line.is_sure => {
            let place = Place::file(&line.file, line.line);
            seen.not_read.push(NotRead {
                next: "ssh -G any-server shows what it uses".to_owned(),
                reason: format!("cannot tell whether {place} applies"),
                place,
                what: Subject::File,
            });
        }
        Some(line) => seen.uses.extend(written(&line)),
        None => {}
    }
    seen
}

/// The first name that a line puts first. "+" and "-" do not choose one.
fn written(line: &settings::Setting) -> Option<Use> {
    if line.value.starts_with(['+', '-']) {
        return None;
    }
    let list = line.value.strip_prefix('^').unwrap_or(&line.value);
    let name = list.split(',').next().filter(|name| !name.is_empty())?;
    let parts = names::ssh_key_exchange(name);
    let algorithm = parts
        .and_then(|parts| parts.into_iter().next())
        .map_or_else(|| name.to_owned(), |(algorithm, _)| algorithm);
    Some(as_use(
        &Place::file(&line.file, line.line),
        (algorithm, Role::KeyExchange),
        &format!("KexAlgorithms {}", line.value),
        Standing::Written,
    ))
}

/// The first name of each list is what this tool gets from a server that has everything.
fn ssh_uses(place: &Place, offer: &Offer) -> Vec<Use> {
    let protocol = ("SSH 2".to_owned(), Role::Protocol);
    let mut uses = vec![as_use(place, protocol, "SSH-2.0", Standing::Chosen)];
    type Reader = fn(&str) -> Option<names::Parts>;
    let lists: [(&[String], Reader, Role); 4] = [
        (
            &offer.key_exchanges,
            names::ssh_key_exchange,
            Role::KeyExchange,
        ),
        (&offer.host_keys, names::ssh_host_key, Role::Signature),
        (&offer.ciphers, names::ssh_cipher, Role::Encryption),
        (&offer.macs, names::ssh_mac, Role::Hash),
    ];
    for (list, read, role) in lists {
        let names_of = list.iter().filter(|name| !names::is_marker(name));
        for (at, name) in names_of.enumerate() {
            let standing = match at {
                0 => Standing::Chosen,
                _ => Standing::Offered,
            };
            let parts = read(name).unwrap_or_else(|| vec![(name.clone(), role)]);
            uses.extend(
                parts
                    .into_iter()
                    .map(|part| as_use(place, part, name, standing)),
            );
        }
    }
    let strict = "kex-strict-c-v00@openssh.com";
    if offer.key_exchanges.iter().any(|name| name == strict) {
        let part = (names::STRICT.to_owned(), Role::Protocol);
        uses.push(as_use(place, part, strict, Standing::Offered));
    }
    uses
}

fn ask_tls(tool: &Tool, end: Instant) -> Seen {
    let mut seen = empty(&tool.path, Some(tool.name), Service::Tls);
    if opens_a_window(tool) {
        unread(
            &mut seen,
            "the developer tools of Apple are not installed",
            "xcode-select --install",
        );
        return seen;
    }
    match listen(tool, &[], end, hello::read) {
        Some(hello) => seen.uses = tls_uses(&seen.place, &hello),
        None => unread(
            &mut seen,
            "it sent nothing that ciphound can read",
            "Start it yourself, and see if it works",
        ),
    }
    seen
}

fn tls_uses(place: &Place, hello: &hello::ClientHello) -> Vec<Use> {
    let mut uses = Vec::new();
    let highest = hello
        .versions
        .iter()
        .filter(|number| names::version(**number).is_some())
        .max();
    for number in &hello.versions {
        let Some(name) = names::version(*number) else {
            continue;
        };
        let standing = match Some(number) == highest {
            true => Standing::Chosen,
            false => Standing::Offered,
        };
        let part = (name.to_owned(), Role::Protocol);
        uses.push(as_use(place, part, name, standing));
    }
    let known = || {
        hello
            .groups
            .iter()
            .filter(|number| names::group(**number).is_some())
    };
    let chosen = known()
        .find(|number| names::POST_QUANTUM_GROUPS.contains(number))
        .or_else(|| known().next());
    for number in known() {
        let Some((algorithm, written)) = names::group(*number) else {
            continue;
        };
        let standing = match Some(number) == chosen {
            true => Standing::Chosen,
            false => Standing::Offered,
        };
        let part = (algorithm.to_owned(), Role::KeyExchange);
        uses.push(as_use(place, part, written, standing));
    }
    uses
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Asked with the settings that somebody can have: every address goes to a mirror.
    #[test]
    fn git_stays_on_this_machine() {
        let words = arguments("git", 9);
        let Ok(asked) = Command::new("git")
            .args(&words[..words.len() - 2])
            .args(["-c", "url.https://mirror.example/.insteadOf=https://"])
            .args(["ls-remote", "--get-url"])
            .args(words.last())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
        else {
            return;
        };
        let address = String::from_utf8_lossy(&asked.stdout);
        assert_eq!(address.trim(), "https://127.0.0.1:9/x.git");
    }

    #[test]
    fn a_line_that_only_adds_chooses_nothing() {
        let line = |value: &str| settings::Setting {
            file: "/etc/x".to_owned(),
            line: 9,
            value: value.to_owned(),
            is_sure: true,
        };
        let found = written(&line("^ecdh-sha2-nistp256")).map(|it| it.algorithm);
        assert_eq!(found.as_deref(), Some("P-256"));
        assert_eq!(written(&line("+diffie-hellman-group1-sha1")), None);
        assert_eq!(written(&line("")), None);
    }
}
