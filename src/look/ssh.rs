//! Read what an SSH server says before any login: its name, and its lists of algorithms.
//!
//! One connection, and never a second one: `sshd` counts the visitors who leave without a login, and
//! can block an address that insists.

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::time::Instant;

use crate::look::bytes::Bytes;
use crate::net::{Failure, Network};
use crate::{VERSION, clean};

/// RFC 4253, section 6.1: no packet has to be larger.
const LARGEST_PACKET: usize = 35_000;
/// A server can say something before its name. Real ones send a few lines.
const LONGEST_START: usize = 16 * 1024;
/// RFC 4251, section 6.
const LONGEST_NAME: usize = 64;
/// Names in one list. A real server has a few dozen, and each one takes room in the report.
const MOST_NAMES: usize = 200;

/// What a server offers, in its own order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Offer {
    /// "SSH-2.0-OpenSSH_10.7". It can change at each connection: it is shown, never compared.
    pub greeting: String,
    pub key_exchanges: Vec<String>,
    pub host_keys: Vec<String>,
    /// Of both directions: servers give the same list twice.
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Offer(Offer),
    /// It only speaks the first version of SSH.
    Ssh1(String),
    /// Not SSH, or a refusal. In a few printable words.
    Other(String),
    /// Connected, then nothing that we can read.
    Failed(Failure),
    /// No connection at all.
    NotOpen(Failure),
}

/// What the bytes received so far say, or None when more is needed.
pub fn read_answer(bytes: &[u8]) -> Option<Answer> {
    let Some((greeting, rest)) = greeting(bytes) else {
        return (bytes.len() > LONGEST_START).then(|| not_ssh(bytes));
    };
    if !greeting.starts_with("SSH-2.") && !greeting.starts_with("SSH-1.99-") {
        return Some(Answer::Ssh1(greeting));
    }
    let mut rest = Bytes(rest);
    let size = rest.number(4)?;
    if size > LARGEST_PACKET {
        return Some(Answer::Other("a damaged answer".to_owned()));
    }
    let packet = rest.take(size)?;
    Some(match read_lists(packet) {
        Some(offer) => Answer::Offer(Offer { greeting, ..offer }),
        None => Answer::Other("a damaged answer".to_owned()),
    })
}

/// The same, when nothing more will come.
pub fn read_last_answer(bytes: &[u8], failure: Failure) -> Answer {
    match read_answer(bytes) {
        Some(answer) => answer,
        None if bytes.is_empty() || greeting(bytes).is_some() => Answer::Failed(failure),
        None => not_ssh(bytes),
    }
}

/// The line that names the server, and what follows it.
fn greeting(bytes: &[u8]) -> Option<(String, &[u8])> {
    let mut start = 0;
    while let Some(size) = bytes[start..].iter().position(|byte| *byte == b'\n') {
        let line = &bytes[start..start + size];
        start += size + 1;
        if line.starts_with(b"SSH-") {
            let line = clean::text(&String::from_utf8_lossy(line), 255);
            return Some((line, &bytes[start..]));
        }
    }
    None
}

/// The first line it said: a refusal of `sshd` is one, such as "Not allowed at this time".
fn not_ssh(bytes: &[u8]) -> Answer {
    Answer::Other(match clean::quoted(bytes) {
        Some(said) => said,
        None => "something that is not SSH".to_owned(),
    })
}

fn read_lists(packet: &[u8]) -> Option<Offer> {
    let mut packet = Bytes(packet);
    let padding = packet.number(1)?;
    let mut content = Bytes(packet.take(packet.0.len().checked_sub(padding)?)?);
    // 20 is KEXINIT, and the 16 bytes that follow are random.
    if content.number(1)? != 20 {
        return None;
    }
    content.take(16)?;
    let mut list = || {
        let names = content.sized(4)?.0;
        let names = names.split(|byte| *byte == b',');
        if names.clone().count() > MOST_NAMES {
            return None;
        }
        let names = names.map(|name| clean::text(&String::from_utf8_lossy(name), LONGEST_NAME));
        Some(names.filter(|name| !name.is_empty()).collect::<Vec<_>>())
    };
    Some(Offer {
        greeting: String::new(),
        key_exchanges: list()?,
        host_keys: list()?,
        ciphers: both(list()?, list()?),
        macs: both(list()?, list()?),
    })
}

fn both(mut there: Vec<String>, back: Vec<String>) -> Vec<String> {
    for name in back {
        if !there.contains(&name) {
            there.push(name);
        }
    }
    there
}

/// Ask an SSH server for its lists, and leave.
pub fn ask(network: &Network, address: SocketAddr, until: Instant) -> Answer {
    let mut connection = match network.open(address, until) {
        Ok(connection) => connection,
        Err(error) => return Answer::NotOpen(Failure::from(&error)),
    };
    // Our own name, so that an administrator sees who came.
    let hello = format!("SSH-2.0-ciphound_{VERSION}\r\n");
    if let Err(error) = connection.write_all(hello.as_bytes()) {
        return Answer::Failed(Failure::from(&error));
    }
    let mut bytes = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        let failure = match connection.read(&mut buffer) {
            Ok(0) => Failure::Cut,
            Ok(size) => {
                bytes.extend(&buffer[..size]);
                match read_answer(&bytes) {
                    Some(answer) => return answer,
                    None => continue,
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => Failure::from(&error),
        };
        return read_last_answer(&bytes, failure);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The packet of a server that offers these lists, in the order of RFC 4253, section 7.1.
    fn packet(lists: [&str; 10]) -> Vec<u8> {
        let mut content = vec![20];
        content.extend([7; 16]);
        for list in lists {
            content.extend((list.len() as u32).to_be_bytes());
            content.extend(list.as_bytes());
        }
        content.extend([0; 5]);
        let mut packet = ((content.len() + 1 + 4) as u32).to_be_bytes().to_vec();
        packet.push(4);
        packet.extend(content);
        packet.extend([0; 4]);
        packet
    }

    const LISTS: [&str; 10] = [
        "curve25519-sha256,ext-info-s",
        "ssh-ed25519",
        "aes128-ctr",
        "aes256-ctr,aes128-ctr",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ];

    #[test]
    fn the_lists_of_a_server() {
        let bytes = [b"Hello\r\nSSH-2.0-Test_1 x\r\n".to_vec(), packet(LISTS)].concat();
        let names = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        let offer = Offer {
            greeting: "SSH-2.0-Test_1 x".to_owned(),
            key_exchanges: names(&["curve25519-sha256", "ext-info-s"]),
            host_keys: names(&["ssh-ed25519"]),
            ciphers: names(&["aes128-ctr", "aes256-ctr"]),
            macs: names(&["hmac-sha2-256"]),
        };
        assert_eq!(read_answer(&bytes), Some(Answer::Offer(offer)));
        for end in 0..bytes.len() {
            assert_eq!(read_answer(&bytes[..end]), None, "{end}");
        }
    }

    #[test]
    fn a_name_cannot_carry_a_command() {
        let evil = "\x1b[2Jevil\n,$(id)";
        let bytes = [b"SSH-2.0-\x1b]0;x\x07\n".to_vec(), {
            let mut lists = LISTS;
            lists[0] = evil;
            packet(lists)
        }]
        .concat();
        let Some(Answer::Offer(offer)) = read_answer(&bytes) else {
            panic!("the lists can be read");
        };
        assert_eq!(offer.greeting, "SSH-2.0-]0;x");
        // The second one is only shown: it is not a name that ciphound knows.
        assert_eq!(offer.key_exchanges, ["[2Jevil", "$(id)"]);
    }

    #[test]
    fn what_is_not_ssh_is_named() {
        let other = |text: &str| Answer::Other(text.to_owned());
        let last = |bytes: &[u8]| read_last_answer(bytes, Failure::Cut);
        assert_eq!(last(b""), Answer::Failed(Failure::Cut));
        assert_eq!(last(b"SSH-2.0-x\r\n"), Answer::Failed(Failure::Cut));
        assert_eq!(
            last(b"Not allowed at this time\r\n"),
            other("\"Not allowed at this time\"")
        );
        assert_eq!(
            last(&[21, 3, 1, 0, 2, 2, 70]),
            other("something that is not SSH")
        );
        assert_eq!(
            read_answer(&[b'\n'; LONGEST_START + 1]),
            Some(other("something that is not SSH"))
        );
        assert_eq!(
            read_answer(b"SSH-1.5-old\n"),
            Some(Answer::Ssh1("SSH-1.5-old".to_owned()))
        );
    }

    #[test]
    fn a_list_without_an_end() {
        let answer = |names: usize| {
            let list = vec!["a"; names].join(",");
            let mut lists = LISTS;
            lists[1] = &list;
            read_answer(&[b"SSH-2.0-x\r\n".to_vec(), packet(lists)].concat())
        };
        assert!(matches!(answer(MOST_NAMES), Some(Answer::Offer(_))));
        let damaged = Answer::Other("a damaged answer".to_owned());
        assert_eq!(answer(MOST_NAMES + 1), Some(damaged));
    }

    #[test]
    fn a_size_that_lies() {
        let start = b"SSH-2.0-x\r\n".to_vec();
        for (size, answer) in [
            (u32::MAX, Some(Answer::Other("a damaged answer".to_owned()))),
            (0, Some(Answer::Other("a damaged answer".to_owned()))),
            (30_000, None),
        ] {
            let bytes = [start.clone(), size.to_be_bytes().to_vec()].concat();
            assert_eq!(read_answer(&bytes), answer, "{size}");
        }
    }
}
