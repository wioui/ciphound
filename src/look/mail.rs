//! The servers of mail. Some ports speak in clear first, and turn TLS on when the client asks:
//! RFC 3207 for SMTP, RFC 9051 for IMAP and RFC 2595 for POP3.
//!
//! It is what a sender or a mail program does before the login. No name, no address and no message is
//! sent.

use std::io::{self, ErrorKind, Read, Write};

use crate::net::Connection;

/// Between servers. The sender does not have to check the certificate.
pub const BETWEEN_SERVERS: u16 = 25;
/// A line is 512 letters in RFC 5321. Some servers say more.
const LONGEST: usize = 4096;
/// The lines of one answer. IMAP can say other things first.
const MOST: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Smtp,
    Imap,
    Pop3,
}

/// The port of a server of mail, with TLS from the first message or after STARTTLS.
pub fn is_mail(port: u16) -> bool {
    starts_in_clear(port) || matches!(port, 465 | 993 | 995)
}

/// Only a mail program reads the certificate there, and no browser.
pub fn is_smtp(port: u16) -> bool {
    matches!(port, 25 | 465 | 587)
}

pub fn starts_in_clear(port: u16) -> bool {
    protocol(port).is_some()
}

fn protocol(port: u16) -> Option<Protocol> {
    match port {
        25 | 587 => Some(Protocol::Smtp),
        143 => Some(Protocol::Imap),
        110 => Some(Protocol::Pop3),
        _ => None,
    }
}

/// Ask for TLS on a port that starts in clear. The next byte is then the first one of TLS.
///
/// `Unsupported` is a server that has no TLS there, and `InvalidInput` one that says something else.
pub fn start(connection: &mut Connection, port: u16) -> io::Result<()> {
    match protocol(port) {
        None => Ok(()),
        Some(protocol) => {
            talk(connection, protocol)?;
            // What was said in clear is not the answer of TLS.
            connection.first.clear();
            Ok(())
        }
    }
}

fn talk(stream: &mut (impl Read + Write), protocol: Protocol) -> io::Result<()> {
    let no_tls = || io::Error::from(ErrorKind::Unsupported);
    let other = || io::Error::from(ErrorKind::InvalidInput);
    match protocol {
        Protocol::Smtp => {
            let (code, _) = reply(stream)?;
            if code != 220 {
                return Err(other());
            }
            // A name that belongs to nobody: RFC 2606. The one of this machine is not for others.
            stream.write_all(b"EHLO ciphound.invalid\r\n")?;
            let (code, lines) = reply(stream)?;
            // A server from before EHLO has no STARTTLS.
            if !matches!(code, 250 | 500 | 502) {
                return Err(other());
            }
            if !lines
                .iter()
                .any(|line| line.trim().eq_ignore_ascii_case("STARTTLS"))
            {
                return Err(no_tls());
            }
            stream.write_all(b"STARTTLS\r\n")?;
            match reply(stream)?.0 {
                220 => Ok(()),
                _ => Err(no_tls()),
            }
        }
        Protocol::Imap => {
            if !starts(&line(stream)?, "* OK") {
                return Err(other());
            }
            stream.write_all(b"a STARTTLS\r\n")?;
            for _ in 0..MOST {
                let line = line(stream)?;
                if starts(&line, "a OK") {
                    return Ok(());
                }
                if starts(&line, "a ") {
                    return Err(no_tls());
                }
                if !line.starts_with('*') {
                    return Err(other());
                }
            }
            Err(other())
        }
        Protocol::Pop3 => {
            if !starts(&line(stream)?, "+OK") {
                return Err(other());
            }
            stream.write_all(b"STLS\r\n")?;
            match starts(&line(stream)?, "+OK") {
                true => Ok(()),
                false => Err(no_tls()),
            }
        }
    }
}

fn starts(line: &str, word: &str) -> bool {
    let start = line.get(..word.len());
    start.is_some_and(|start| start.eq_ignore_ascii_case(word))
}

/// One answer of SMTP: "250-SIZE", then "250 STARTTLS". Its number, and the text of its lines.
fn reply(stream: &mut impl Read) -> io::Result<(u16, Vec<String>)> {
    let mut lines = Vec::new();
    for _ in 0..MOST {
        let line = line(stream)?;
        let code = line.get(..3).and_then(|code| code.parse::<u16>().ok());
        let Some(code) = code else {
            break;
        };
        let rest = line.get(3..).unwrap_or_default();
        lines.push(rest.get(1..).unwrap_or_default().to_owned());
        if !rest.starts_with('-') {
            return Ok((code, lines));
        }
    }
    Err(ErrorKind::InvalidInput.into())
}

/// One line, one byte after the other: what comes after the last one belongs to TLS.
fn line(stream: &mut impl Read) -> io::Result<String> {
    let mut bytes = Vec::new();
    let mut byte = [0];
    while bytes.len() < LONGEST {
        match stream.read(&mut byte) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(_) if byte[0] == b'\n' => {
                return Ok(String::from_utf8_lossy(&bytes).trim_end().to_owned());
            }
            Ok(_) => bytes.push(byte[0]),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Err(ErrorKind::InvalidInput.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server that says all its lines, whatever it hears.
    struct Script {
        says: io::Cursor<Vec<u8>>,
        heard: Vec<u8>,
    }

    impl Read for Script {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.says.read(buffer)
        }
    }

    impl Write for Script {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.heard.extend(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// How it ends, what the server heard, and what is left for TLS.
    fn told(protocol: Protocol, says: &str) -> (Result<(), ErrorKind>, String, String) {
        let mut script = Script {
            says: io::Cursor::new(says.as_bytes().to_vec()),
            heard: Vec::new(),
        };
        let done = talk(&mut script, protocol).map_err(|error| error.kind());
        let mut left = String::new();
        script.says.read_to_string(&mut left).expect("a text");
        let heard = String::from_utf8(script.heard).expect("a text");
        (done, heard.replace("\r\n", "|"), left)
    }

    #[test]
    fn a_server_turns_tls_on() {
        for (protocol, says, heard) in [
            (
                Protocol::Smtp,
                "220-wait\r\n220 mail.example ESMTP\r\n250-mail.example\r\n250-SIZE 1000\r\n\
                 250 starttls\r\n220 go\r\nTLS",
                "EHLO ciphound.invalid|STARTTLS|",
            ),
            (
                Protocol::Imap,
                "* OK [CAPABILITY IMAP4rev1] ready\r\n* CAPABILITY IMAP4rev1\r\na ok go\r\nTLS",
                "a STARTTLS|",
            ),
            (Protocol::Pop3, "+OK ready\n+OK go\nTLS", "STLS|"),
        ] {
            let expected = (Ok(()), heard.to_owned(), "TLS".to_owned());
            assert_eq!(told(protocol, says), expected, "{protocol:?}");
        }
    }

    #[test]
    fn a_server_without_tls_is_not_a_server_that_says_something_else() {
        let (none, other) = (ErrorKind::Unsupported, ErrorKind::InvalidInput);
        for (protocol, says, expected) in [
            (Protocol::Smtp, "220 a\r\n250-a\r\n250 SIZE\r\n", none),
            (Protocol::Smtp, "220 a\r\n502 what?\r\n", none),
            (
                Protocol::Smtp,
                "220 a\r\n250 STARTTLS\r\n454 not now\r\n",
                none,
            ),
            (Protocol::Smtp, "554 go away\r\n", other),
            (Protocol::Smtp, "220 a\r\n550 who are you?\r\n", other),
            (Protocol::Smtp, "HTTP/1.1 400 Bad Request\r\n", other),
            (Protocol::Smtp, "220 a\r\n", ErrorKind::UnexpectedEof),
            (Protocol::Imap, "* OK a\r\na BAD no\r\n", none),
            (Protocol::Imap, "* BYE full\r\n", other),
            (Protocol::Pop3, "+OK a\r\n-ERR no\r\n", none),
            (Protocol::Pop3, "SSH-2.0-a\r\n", other),
        ] {
            let (done, ..) = told(protocol, says);
            assert_eq!(done, Err(expected), "{protocol:?}: {says}");
        }
    }

    #[test]
    fn an_answer_without_an_end_ends() {
        let long = "2".repeat(100_000);
        assert!(told(Protocol::Smtp, &long).0.is_err());
        assert!(told(Protocol::Smtp, &"220-a\r\n".repeat(10_000)).0.is_err());
        let endless = format!("* OK a\r\n{}", "* 1 EXISTS\r\n".repeat(10_000));
        assert!(told(Protocol::Imap, &endless).0.is_err());
        // Letters of more than one byte, where a number is expected.
        assert!(told(Protocol::Smtp, "é20 a\r\n").0.is_err());
        assert!(told(Protocol::Imap, "* é\r\n").0.is_err());
    }
}
