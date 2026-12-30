//! The only module that opens a connection.
//!
//! Every connection has a time limit and a size limit: a server can be slow, silent or endless.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::TrustAnchor;

/// More than any answer we read: the largest is a chain of certificates.
const LIMIT: usize = 128 * 1024;
/// Enough to see that a server speaks something else.
const FIRST: usize = 64;

/// The addresses of a name.
pub type Resolver = dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync;
/// Opens a connection to an address, in a limited time.
pub type Connector = dyn Fn(&SocketAddr, Duration) -> io::Result<TcpStream> + Send + Sync;

/// How to reach servers, and which authorities are public. The tests bring their own.
#[derive(Clone)]
pub struct Network {
    pub resolver: Arc<Resolver>,
    pub connector: Arc<Connector>,
    pub roots: Arc<[TrustAnchor<'static>]>,
    /// For one connection.
    pub patience: Duration,
    /// For a whole server.
    pub total: Duration,
    /// Port 22, when nobody asked for it: it is often closed.
    pub guess: Duration,
}

impl Default for Network {
    fn default() -> Self {
        Self {
            resolver: Arc::new(|host, port| Ok((host, port).to_socket_addrs()?.collect())),
            connector: Arc::new(TcpStream::connect_timeout),
            roots: webpki_roots::TLS_SERVER_ROOTS.into(),
            patience: Duration::from_secs(5),
            total: Duration::from_secs(15),
            guess: Duration::from_secs(2),
        }
    }
}

impl Network {
    /// The addresses of a host. The system has no time limit for this question, so it is asked apart.
    pub fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if let Ok(address) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(address, port)]);
        }
        let (tell, told) = mpsc::channel();
        let resolver = Arc::clone(&self.resolver);
        let name = host.to_owned();
        thread::spawn(move || tell.send(resolver(&name, port)));
        told.recv_timeout(self.patience)
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
    }

    /// A server of mail makes an unknown visitor wait before it says anything: six seconds in Postfix.
    #[must_use]
    pub fn for_mail(&self) -> Self {
        Self {
            patience: self.patience * 2,
            total: self.total * 3,
            ..self.clone()
        }
    }

    pub fn open(&self, address: SocketAddr, until: Instant) -> io::Result<Connection> {
        let stream = (self.connector)(&address, left(until)?)?;
        // Each message is whole: waiting to send more only makes the answer late.
        let _ = stream.set_nodelay(true);
        Ok(Connection {
            stream,
            until,
            left: LIMIT,
            first: Vec::new(),
        })
    }
}

/// A connection that ends by itself.
pub struct Connection {
    stream: TcpStream,
    until: Instant,
    left: usize,
    /// The start of what the server said.
    pub first: Vec<u8>,
}

/// The time that is left. A socket takes "zero" for "for ever".
fn left(until: Instant) -> io::Result<Duration> {
    until
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

impl Read for Connection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Err(io::Error::from(io::ErrorKind::FileTooLarge));
        }
        self.stream.set_read_timeout(Some(left(self.until)?))?;
        let room = buffer.len().min(self.left);
        let size = self.stream.read(&mut buffer[..room])?;
        self.left -= size;
        let missing = FIRST.saturating_sub(self.first.len());
        self.first.extend(&buffer[..size.min(missing)]);
        Ok(size)
    }
}

impl Write for Connection {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(left(self.until)?))?;
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// How a connection failed, in the few ways that mean something to a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Failure {
    /// Nothing listens there.
    Closed,
    /// No route to this address.
    Unreachable,
    /// The server or something on the way ended the connection.
    Cut,
    Silence,
    /// The answer never ends.
    Endless,
    /// A server of mail that speaks in clear, and has no STARTTLS.
    NoStartTls,
    /// Something else answers on a port of mail.
    NotMail,
}

impl From<&io::Error> for Failure {
    fn from(error: &io::Error) -> Self {
        use io::ErrorKind as Kind;
        match error.kind() {
            Kind::ConnectionRefused => Self::Closed,
            Kind::TimedOut | Kind::WouldBlock => Self::Silence,
            Kind::HostUnreachable
            | Kind::NetworkUnreachable
            | Kind::NetworkDown
            | Kind::AddrNotAvailable
            | Kind::PermissionDenied => Self::Unreachable,
            Kind::FileTooLarge => Self::Endless,
            // See `look::mail`.
            Kind::Unsupported => Self::NoStartTls,
            Kind::InvalidInput => Self::NotMail,
            _ => Self::Cut,
        }
    }
}

/// Do the same thing for each item, a few at the same time, and keep their order.
///
/// None is for an item whose work ended in a panic: one bad answer must not hide the others.
pub fn a_few_at_once<T: Sync, R: Send>(
    items: &[T],
    limit: usize,
    work: impl Fn(&T) -> R + Sync,
) -> Vec<Option<R>> {
    let next = AtomicUsize::new(0);
    let (tell, told) = mpsc::channel();
    thread::scope(|scope| {
        for _ in 0..limit.min(items.len()) {
            let (next, work, tell) = (&next, &work, tell.clone());
            scope.spawn(move || {
                while let Some((at, item)) = {
                    let at = next.fetch_add(1, Ordering::Relaxed);
                    items.get(at).map(|item| (at, item))
                } {
                    let done =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(item)));
                    let _ = tell.send((at, done.ok()));
                }
            });
        }
    });
    drop(tell);
    let mut results: Vec<Option<R>> = items.iter().map(|_| None).collect();
    for (at, result) in told {
        results[at] = result;
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn a_few_at_once_keeps_the_order() {
        let items: Vec<usize> = (0..50).collect();
        let busy = AtomicUsize::new(0);
        let most = AtomicUsize::new(0);
        let done = a_few_at_once(&items, 3, |item| {
            let now = busy.fetch_add(1, Ordering::SeqCst) + 1;
            most.fetch_max(now, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(1));
            busy.fetch_sub(1, Ordering::SeqCst);
            item * 2
        });
        assert!(
            done.iter()
                .enumerate()
                .all(|(at, item)| *item == Some(at * 2))
        );
        assert!(most.load(Ordering::SeqCst) <= 3);
    }

    #[test]
    fn an_endless_answer_ends() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                while stream.write_all(&[b'x'; 4096]).is_ok() {}
            }
        });
        let until = Instant::now() + Duration::from_secs(5);
        let mut connection = Network::default()
            .open(address, until)
            .expect("a connection");
        let mut bytes = Vec::new();
        let error = connection.read_to_end(&mut bytes).expect_err("a limit");
        assert_eq!(Failure::from(&error), Failure::Endless);
        assert_eq!((bytes.len(), connection.first.len()), (LIMIT, FIRST));
    }

    #[test]
    fn a_silent_server_does_not_keep_us() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("an address");
        let started = Instant::now();
        let until = started + Duration::from_millis(200);
        let mut connection = Network::default()
            .open(address, until)
            .expect("a connection");
        let error = connection.read(&mut [0; 10]).expect_err("nothing comes");
        assert_eq!(Failure::from(&error), Failure::Silence);
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
