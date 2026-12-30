//! 100,000 damaged copies of the recorded answers: no reader crashes, and nothing strange is printed.

use std::thread;

use ciphound::look::{certificate, ssh, tls};
use ciphound::net::Failure;
use ciphound::report::data;
use ciphound::report::terminal::{self, Screen};
use rustls::pki_types::TrustAnchor;

use crate::play::{self, Server, Then};
use crate::{RULES, SERVERS, look};

const COPIES: usize = 100_000;
/// Those that go through the whole program.
const WHOLE: usize = 400;

/// The same numbers at each run, so that a crash can be played again: SplitMix64.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, below: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % below.max(1) as u64) as usize
    }

    /// One to four damages: a byte, a size, a cut, a part that is gone, repeated or foreign.
    fn damage(&mut self, bytes: &mut Vec<u8>, other: &[u8]) {
        for _ in 0..=self.roll(4) {
            let (at, to) = (self.roll(bytes.len()), self.roll(bytes.len() + 1));
            let (at, to) = (at.min(to), at.max(to));
            match self.roll(6) {
                0 if at < bytes.len() => bytes[at] = self.roll(256) as u8,
                1 if at < bytes.len() => bytes[at] = [0, 1, 0x7f, 0x80, 0xff][self.roll(5)],
                2 => bytes.truncate(to),
                3 => drop(bytes.drain(at..to)),
                4 => {
                    let part = bytes[at..to.min(at + 300)].to_vec();
                    drop(bytes.splice(at..at, part));
                }
                _ => {
                    let from = self.roll(other.len());
                    let part = other[from..other.len().min(from + 40)].iter().copied();
                    drop(bytes.splice(at..at, part));
                }
            }
        }
    }
}

/// Says which copy it was when a reader panics.
struct Copy(usize);

impl Drop for Copy {
    fn drop(&mut self) {
        if thread::panicking() {
            eprintln!("with the copy {}", self.0);
        }
    }
}

/// Do something with each copy, on every processor.
fn each(copies: usize, work: impl Fn(&mut Dice) + Sync) {
    let threads = thread::available_parallelism().map_or(4, usize::from);
    thread::scope(|scope| {
        for first in 0..threads {
            let work = &work;
            scope.spawn(move || {
                for copy in (first..copies).step_by(threads) {
                    let _copy = Copy(copy);
                    work(&mut Dice(copy as u64));
                }
            });
        }
    });
}

fn is_printable(text: &str) -> bool {
    !text.chars().any(char::is_control)
}

#[test]
fn no_reader_crashes() {
    let ports = || SERVERS.iter().flat_map(|server| &server.ports);
    let says = ports().flat_map(|port| &port.says);
    let says: Vec<&[u8]> = says.map(|said| &said.bytes[..]).collect();
    let chains = ports().flat_map(|port| &port.visit);
    let chains: Vec<&Vec<Vec<u8>>> = chains.map(|visit| &visit.certificates).collect();
    let good = SERVERS.iter().find(|server| server.host == "good.example");
    let (network, _) = play::network(good.expect("a server"));
    let roots: &[TrustAnchor<'_>] = &network.roots;
    assert!(says.len() > 100 && chains.len() > 30 && !roots.is_empty());

    each(COPIES, |dice| {
        let other = says[dice.roll(says.len())];
        let mut bytes = says[dice.roll(says.len())].to_vec();
        dice.damage(&mut bytes, other);
        let answer = tls::read_last_answer(&bytes, Failure::Cut);
        match &answer {
            tls::Answer::Hello(hello) => drop(certificate::chain(
                &hello.certificates,
                "good.example",
                roots,
            )),
            tls::Answer::Other(said) => assert!(is_printable(said), "{said:?}"),
            _ => {}
        }
        assert!(tls::read_answer(&bytes).is_none_or(|early| early == answer));
        let answer = ssh::read_last_answer(&bytes, Failure::Cut);
        match &answer {
            ssh::Answer::Offer(offer) => {
                let lists = [
                    &offer.key_exchanges,
                    &offer.host_keys,
                    &offer.ciphers,
                    &offer.macs,
                ];
                assert!(is_printable(&offer.greeting), "{offer:?}");
                assert!(lists.into_iter().flatten().all(|name| is_printable(name)));
            }
            ssh::Answer::Other(said) => assert!(is_printable(said), "{said:?}"),
            _ => {}
        }
        assert!(ssh::read_answer(&bytes).is_none_or(|early| early == answer));

        let mut chain = chains[dice.roll(chains.len())].clone();
        let at = dice.roll(chain.len());
        dice.damage(&mut chain[at], other);
        drop(certificate::chain(&chain, "good.example", roots));
    });
}

/// A server where most of the answers are damaged.
fn damaged(server: &Server, dice: &mut Dice) -> Server {
    let mut server = server.clone();
    for port in &mut server.ports {
        for said in &mut port.says {
            let other = said.bytes.clone();
            if dice.roll(3) > 0 {
                dice.damage(&mut said.bytes, &other);
            }
            // Nobody has to wait for what never comes.
            said.then = Then::Cut;
        }
        for certificate in port
            .visit
            .iter_mut()
            .flat_map(|visit| &mut visit.certificates)
        {
            if dice.roll(3) == 0 {
                dice.damage(certificate, &[0x30, 0x82, 0xff, 0xff]);
            }
        }
    }
    server
}

#[test]
fn nothing_strange_is_printed() {
    let is_quick = |server: &&Server| {
        let mut says = server.ports.iter().flat_map(|port| &port.says);
        !server.ports.iter().any(|port| port.is_lost)
            && !says.any(|said| said.then == Then::Repeat || said.bytes.is_empty())
    };
    let servers: Vec<&Server> = SERVERS.iter().filter(is_quick).collect();
    assert!(servers.len() > 40);
    each(WHOLE, |dice| {
        let server = damaged(servers[dice.roll(servers.len())], dice);
        let report = match look(&server).0 {
            Ok(report) => report,
            Err(error) => return assert!(is_printable(&error.message), "{error:?}"),
        };
        for everything in [false, true] {
            let screen = Screen {
                width: 80,
                height: 24,
                color: false,
                ascii_only: false,
                everything,
                whippet: false,
            };
            let text = terminal::render(&report, &RULES, screen);
            assert!(text.lines().all(is_printable), "{text}");
        }
        let json = data::to_json(&data::to_dict(&report, &RULES));
        assert!(json.lines().all(is_printable), "{json}");
    });
}
