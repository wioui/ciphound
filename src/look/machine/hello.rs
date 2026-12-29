//! Read the first message of a TLS client, the ClientHello: what it offers.

use crate::look::bytes::Bytes;

/// Far more than a hello with post-quantum keys.
pub const LARGEST: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientHello {
    pub versions: Vec<u16>,
    /// In the order of the client.
    pub groups: Vec<u16>,
}

/// None until the whole message is there, and for what is not one.
pub fn read(bytes: &[u8]) -> Option<ClientHello> {
    // The message can be cut in several records.
    let mut records = Bytes(bytes);
    let mut message = Vec::new();
    loop {
        if records.number(1)? != 22 {
            return None;
        }
        records.take(2)?;
        message.extend_from_slice(records.sized(2)?.0);
        if message.len() > LARGEST {
            return None;
        }
        let mut whole = Bytes(&message);
        if let (Some(kind), Some(body)) = (whole.number(1), whole.sized(3)) {
            return (kind == 1).then(|| body_of(body)).flatten();
        }
    }
}

fn body_of(mut body: Bytes) -> Option<ClientHello> {
    let version = body.u16()?;
    body.take(32)?;
    body.sized(1)?;
    body.sized(2)?;
    body.sized(1)?;
    let mut hello = ClientHello::default();
    let mut extensions = body.sized(2).unwrap_or(Bytes(&[]));
    while let (Some(kind), Some(mut content)) = (extensions.u16(), extensions.sized(2)) {
        match kind {
            10 => hello.groups = numbers(content.sized(2)?),
            43 => hello.versions = numbers(content.sized(1)?),
            _ => {}
        }
    }
    if hello.versions.is_empty() {
        hello.versions.push(version);
    }
    Some(hello)
}

fn numbers(mut list: Bytes) -> Vec<u16> {
    let mut numbers = Vec::new();
    while let Some(number) = list.u16() {
        // Each once: a list made to hurt stays short.
        if numbers.len() < 64 && !numbers.contains(&number) {
            numbers.push(number);
        }
    }
    numbers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hello_in_two_records() {
        let mut body = vec![3, 3];
        body.extend([0; 32]);
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        let extensions = [
            [0, 10, 0, 6, 0, 4, 0x11, 0xEC, 0, 29].as_slice(),
            &[0, 43, 0, 5, 4, 3, 4, 3, 3],
        ]
        .concat();
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut message = vec![1, 0, 0, body.len() as u8];
        message.extend(body);
        let (first, second) = message.split_at(10);
        let mut bytes = Vec::new();
        for part in [first, second] {
            bytes.extend([22, 3, 1, 0, part.len() as u8]);
            bytes.extend(part);
        }
        let expected = ClientHello {
            versions: vec![0x0304, 0x0303],
            groups: vec![0x11EC, 0x001D],
        };
        assert_eq!(read(&bytes), Some(expected));
        for end in 0..bytes.len() {
            assert_eq!(read(&bytes[..end]), None, "{end}");
        }
    }
}
