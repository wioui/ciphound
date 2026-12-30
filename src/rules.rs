//! The rules: what is weak, what stops and when, how to recognise a product and repair it.
//!
//! They are data, in the files of `rules/`, built into the program. `build.rs` refuses a rule that
//! has no source.

use std::net::IpAddr;

use jiff::civil::Date;
use toml::{Table, Value};

use crate::errors::{CiphoundError, Result};
use crate::model::{Change, Kind, Risk, Role, Service, Source, When};

const ALGORITHMS: &str = include_str!("../rules/algorithms.toml");
const CHANGES: &str = include_str!("../rules/changes.toml");
const PRODUCTS: [&str; 8] = [
    include_str!("../rules/products/acme.toml"),
    include_str!("../rules/products/mail.toml"),
    include_str!("../rules/products/openssh.toml"),
    include_str!("../rules/products/openssl.toml"),
    include_str!("../rules/products/providers.toml"),
    include_str!("../rules/products/services.toml"),
    include_str!("../rules/products/ssh.toml"),
    include_str!("../rules/products/web.toml"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    pub algorithms: Vec<Algorithm>,
    pub weak: Vec<Claim>,
    pub old: Vec<Claim>,
    /// Weak or not by what it protects, and nothing shows what that is.
    pub unclear: Vec<Claim>,
    pub flaws: Vec<Flaw>,
    pub stops: Vec<Stop>,
    pub lifetimes: Vec<Lifetime>,
    pub signings: Vec<Signing>,
    pub products: Vec<Product>,
    /// The visitor of an SSH server, when nobody says which one.
    pub client: Client,
    /// The day of the rules: each one was read on this day or before.
    pub read: Date,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Algorithm {
    pub name: String,
    pub also: Vec<String>,
    /// A size follows the name: RSA-2048.
    pub has_sizes: bool,
    pub falls_to_quantum: bool,
    pub is_post_quantum: bool,
    pub source: Source,
}

/// Something that is said of an algorithm in a role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub algorithms: Vec<String>,
    pub role: Role,
    /// Only for smaller keys than this.
    pub below: Option<usize>,
    /// Only for these names in the protocol, with "*" for any text.
    pub written: Option<String>,
    /// Only where it was seen in this: SSH, or a file of code.
    pub service: Option<Service>,
    /// Only for a certificate that this owner signed: "Amazon".
    pub signer: Option<String>,
    pub why: String,
    pub source: Source,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flaw {
    pub name: String,
    pub why: String,
    pub source: Source,
}

/// What somebody will refuse, and to whom it matters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stop {
    pub change: Change,
    pub algorithm: Option<String>,
    /// The names in the protocol. Empty for all.
    pub written: Vec<String>,
    pub role: Role,
    pub only: Only,
    /// It counts for its mail program too, and not only for its browser.
    pub mail: bool,
}

/// A day from which no authority signs a new certificate with a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signing {
    pub who: String,
    pub from: Date,
    /// The key of the authority.
    pub algorithm: String,
    pub source: Source,
}

/// The longest life of a new certificate of the public web, from a day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lifetime {
    pub from: Date,
    pub days: i64,
    pub source: Source,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Only {
    /// A chain that leads to an authority of the public web.
    Public,
    /// The last authority of such a chain.
    PublicRoot,
    /// The `ssh` of OpenSSH refuses it: a server that has nothing else is concerned.
    SshClient,
    /// The `sshd` of OpenSSH refuses it: a client that has nothing else is concerned.
    SshServer,
    /// This server refuses it: a client that has nothing else for it is concerned.
    Host(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductKind {
    /// What a server of web sites uses for TLS.
    Library,
    /// A server of web sites. Nothing shows which one answers.
    Web,
    /// A server that receives mail: SMTP. Nothing shows which one answers.
    Smtp,
    /// A server where people read their mail: IMAP and POP3.
    Imap,
    /// What asks an authority for certificates. Nothing shows which one it was.
    Acme,
    /// It stands in front of a site, and its settings belong to the owner of the site.
    Provider,
    /// Only its owner can change it.
    Service,
    Ssh,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Product {
    pub name: String,
    pub kind: ProductKind,
    pub hosts: Vec<String>,
    pub addresses: Vec<Range>,
    /// Its name in the greeting of an SSH server: "OpenSSH_*".
    pub greeting: Option<String>,
    pub recipes: Vec<Recipe>,
}

/// 9.6 is after 9, and before 10.
pub type Version = (u32, u32);

/// How to repair one thing in one product.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipe {
    /// What it repairs: one of the words of `fix::TOPICS`.
    pub topics: Vec<String>,
    /// The first version that it is for, and the first one that it is not for.
    pub from: Option<Version>,
    pub before: Option<Version>,
    /// What needs another way than the others: "Red Hat". Or the name of a second way: "Paid".
    pub system: Option<String>,
    /// When it is not the usual one for this topic.
    pub kind: Option<Kind>,
    /// When it is not "test it".
    pub risk: Option<Risk>,
    pub place: String,
    pub say: String,
    pub lines: Vec<Line>,
    /// The commands that check the new settings, then use them.
    pub then: Vec<String>,
    pub undo: String,
    pub source: Source,
}

/// A line of settings, or a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub text: String,
    /// Only when one of the names to repair has this form.
    pub only: Option<String>,
}

impl Line {
    pub fn repairs(&self, name: &str) -> bool {
        let only = self.only.as_ref();
        only.is_none_or(|pattern| matches(pattern, name))
    }
}

impl Recipe {
    /// `names` is what has to be repaired: half of it is not a repair.
    pub fn is_for(&self, topic: &str, version: Option<Version>, names: &[String]) -> bool {
        let fits = |limit: Option<Version>, fits: fn(Version, Version) -> bool| match limit {
            Some(limit) => version.is_some_and(|version| fits(version, limit)),
            None => true,
        };
        let is_repaired = |name: &String| self.lines.iter().any(|line| line.repairs(name));
        self.topics.iter().any(|known| known == topic)
            && fits(self.from, |version, from| version >= from)
            && fits(self.before, |version, before| version < before)
            && (self.lines.is_empty() || names.iter().all(is_repaired))
    }
}

impl Product {
    /// "9.6" in "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13". None when it says something else.
    pub fn version(&self, greeting: &str) -> Option<Version> {
        let start = self.greeting.as_deref()?.strip_suffix('*')?;
        read_version(software(greeting)?.strip_prefix(start)?)
    }
}

/// "OpenSSH_9.6p1 Ubuntu-3ubuntu13" in "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13".
pub fn software(greeting: &str) -> Option<&str> {
    greeting.splitn(3, '-').nth(2)
}

fn read_version(text: &str) -> Option<Version> {
    let mut parts = text.splitn(2, '.');
    let number = |part: &str| {
        let end = part.find(|c: char| !c.is_ascii_digit());
        part[..end.unwrap_or(part.len())].parse().ok()
    };
    Some((
        number(parts.next()?)?,
        parts.next().and_then(number).unwrap_or(0),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub name: String,
    pub version: String,
    pub key_exchanges: Vec<String>,
    pub host_keys: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
    pub source: Source,
}

/// "104.16.0.0/13"
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    start: IpAddr,
    bits: u32,
}

impl Range {
    fn parse(text: &str) -> Option<Self> {
        let (start, bits) = text.split_once('/')?;
        let (start, bits) = (start.parse::<IpAddr>().ok()?, bits.parse().ok()?);
        let longest = if start.is_ipv4() { 32 } else { 128 };
        (bits <= longest).then_some(Self { start, bits })
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        let same = |start: u128, address: u128, longest: u32| {
            let rest = longest - self.bits;
            start.checked_shr(rest) == address.checked_shr(rest)
        };
        match (self.start, address.to_canonical()) {
            (IpAddr::V4(start), IpAddr::V4(address)) => {
                same(start.to_bits().into(), address.to_bits().into(), 32)
            }
            (IpAddr::V6(start), IpAddr::V6(address)) => {
                same(start.to_bits(), address.to_bits(), 128)
            }
            _ => false,
        }
    }
}

/// True when a text has this form, where "*" is for any text.
pub fn matches(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or("");
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    let Some(last) = parts.pop() else {
        return rest.is_empty();
    };
    for part in parts {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

impl Claim {
    pub fn is_about(&self, algorithm: &Algorithm, size: Option<usize>, written: &str) -> bool {
        self.algorithms.contains(&algorithm.name)
            && self
                .below
                .is_none_or(|below| size.is_some_and(|size| size < below))
            && self
                .written
                .as_ref()
                .is_none_or(|pattern| matches(pattern, written))
    }
}

impl Rules {
    pub fn load() -> Result<Self> {
        Self::read(ALGORITHMS, CHANGES, &PRODUCTS).map_err(|why| {
            CiphoundError::new(
                "rules",
                format!("The rules of ciphound cannot be read: {why}"),
                "This is a mistake of ciphound: https://github.com/wioui/ciphound/issues",
            )
        })
    }

    fn read(
        algorithms: &str,
        changes: &str,
        products: &[&str],
    ) -> std::result::Result<Self, String> {
        let algorithms = parse(algorithms)?;
        let changes = parse(changes)?;
        let products = products
            .iter()
            .map(|text| parse(text))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let clients = products.iter().flat_map(|file| entries(file, "client"));
        let client = clients.map(client).next().ok_or("no client")??;
        let mut rules = Self {
            algorithms: each(&algorithms, "algorithm", algorithm)?,
            weak: each(&algorithms, "weak", claim)?,
            old: each(&algorithms, "old", claim)?,
            unclear: each(&algorithms, "unclear", claim)?,
            flaws: each(&algorithms, "flaw", flaw)?,
            stops: each(&changes, "change", stop)?,
            lifetimes: each(&changes, "lifetime", lifetime)?,
            signings: each(&changes, "signing", signing)?,
            products: Vec::new(),
            read: client.source.read,
            client,
        };
        for file in &products {
            rules.products.extend(each(file, "product", product)?);
        }
        rules.read = rules.days().max().unwrap_or(rules.read);
        Ok(rules)
    }

    fn days(&self) -> impl Iterator<Item = Date> + '_ {
        let algorithms = self.algorithms.iter().map(|known| &known.source);
        let claims = self.weak.iter().chain(&self.old).chain(&self.unclear);
        let claims = claims.map(|claim| &claim.source);
        let stops = self.stops.iter().map(|stop| &stop.change.source);
        let lifetimes = self.lifetimes.iter().map(|lifetime| &lifetime.source);
        let signings = self.signings.iter().map(|signing| &signing.source);
        let recipes = self.products.iter().flat_map(|product| &product.recipes);
        algorithms
            .chain(claims)
            .chain(stops)
            .chain(lifetimes)
            .chain(signings)
            .chain(recipes.map(|recipe| &recipe.source))
            .map(|source| source.read)
    }

    /// The rule of "RSA-2048", and its size.
    pub fn algorithm(&self, name: &str) -> Option<(&Algorithm, Option<usize>)> {
        if let Some(known) = self.algorithms.iter().find(|known| known.name == name) {
            return Some((known, None));
        }
        let (family, size) = name.rsplit_once('-')?;
        let size = size.parse().ok()?;
        let known = self.algorithms.iter().find(|known| known.name == family)?;
        known.has_sizes.then_some((known, Some(size)))
    }

    /// What somebody means with "prime256v1" or "rsa-2048".
    pub fn meant(&self, word: &str) -> Option<String> {
        let word = word.to_lowercase();
        let is_name =
            |known: &&Algorithm| known.name.to_lowercase() == word || known.also.contains(&word);
        if let Some(known) = self.algorithms.iter().find(is_name) {
            return Some(known.name.clone());
        }
        let (family, size) = word.rsplit_once('-')?;
        let size: usize = size.parse().ok()?;
        let mut families = self.algorithms.iter().filter(|known| known.has_sizes);
        let known = families.find(|known| known.name.to_lowercase() == family)?;
        Some(format!("{}-{size}", known.name))
    }

    pub fn flaw(&self, name: &str) -> Option<&Flaw> {
        self.flaws.iter().find(|flaw| flaw.name == name)
    }
}

// --- from TOML -----------------------------------------------------------------------------------

type Read<T> = std::result::Result<T, String>;

fn parse(text: &str) -> Read<Table> {
    text.parse::<Table>().map_err(|error| error.to_string())
}

fn entries<'a>(file: &'a Table, name: &str) -> impl Iterator<Item = &'a Table> + use<'a> {
    let list = file.get(name).and_then(Value::as_array);
    list.into_iter().flatten().filter_map(Value::as_table)
}

fn each<T>(file: &Table, name: &str, read: fn(&Table) -> Read<T>) -> Read<Vec<T>> {
    entries(file, name).map(read).collect()
}

fn maybe<'a>(entry: &'a Table, key: &str) -> Option<&'a str> {
    entry.get(key).and_then(Value::as_str)
}

fn text(entry: &Table, key: &str) -> Read<String> {
    maybe(entry, key)
        .map(str::to_owned)
        .ok_or_else(|| format!("no {key} in {entry}"))
}

fn or_empty(entry: &Table, key: &str) -> String {
    maybe(entry, key).unwrap_or_default().to_owned()
}

fn list(entry: &Table, key: &str) -> Vec<String> {
    let list = entry.get(key).and_then(Value::as_array);
    let texts = list.into_iter().flatten().filter_map(Value::as_str);
    texts.map(str::to_owned).collect()
}

/// "ssl_protocols TLSv1.2 TLSv1.3;", or { for = "3des-cbc", line = "Ciphers -3des-cbc" }
fn line(value: &Value) -> Read<Line> {
    match value {
        Value::String(text) => Ok(Line {
            text: text.clone(),
            only: None,
        }),
        Value::Table(entry) => Ok(Line {
            text: text(entry, "line")?,
            only: Some(text(entry, "for")?),
        }),
        other => Err(format!("{other} is no line")),
    }
}

fn flag(entry: &Table, key: &str) -> bool {
    entry.get(key).and_then(Value::as_bool) == Some(true)
}

fn day(value: Option<&Value>) -> Option<Date> {
    let day = value?.as_datetime()?.date?;
    let (year, month, day) = (day.year, day.month, day.day);
    Date::new(
        year.try_into().ok()?,
        month.try_into().ok()?,
        day.try_into().ok()?,
    )
    .ok()
}

fn source(entry: &Table) -> Read<Source> {
    Ok(Source {
        url: text(entry, "source")?,
        read: day(entry.get("read")).ok_or_else(|| format!("no day in {entry}"))?,
    })
}

fn role(entry: &Table) -> Read<Role> {
    let word = text(entry, "role")?;
    let mut roles = Role::ALL.into_iter();
    roles
        .find(|role| role.word() == word)
        .ok_or_else(|| format!("no role is called {word}"))
}

fn algorithm(entry: &Table) -> Read<Algorithm> {
    Ok(Algorithm {
        name: text(entry, "name")?,
        also: list(entry, "also"),
        has_sizes: flag(entry, "sizes"),
        falls_to_quantum: flag(entry, "falls_to_quantum"),
        is_post_quantum: flag(entry, "post_quantum"),
        source: source(entry)?,
    })
}

fn claim(entry: &Table) -> Read<Claim> {
    let below = entry.get("below").and_then(Value::as_integer);
    Ok(Claim {
        algorithms: list(entry, "algorithms"),
        role: role(entry)?,
        below: below.and_then(|below| below.try_into().ok()),
        written: maybe(entry, "written").map(str::to_owned),
        service: match maybe(entry, "service") {
            Some(word) => {
                let mut services = [Service::Tls, Service::Ssh, Service::Other].into_iter();
                let service = services.find(|service| service.word() == word);
                Some(service.ok_or_else(|| format!("no service is called {word}"))?)
            }
            None => None,
        },
        signer: maybe(entry, "signer").map(str::to_owned),
        why: text(entry, "why")?,
        source: source(entry)?,
    })
}

fn flaw(entry: &Table) -> Read<Flaw> {
    Ok(Flaw {
        name: text(entry, "name")?,
        why: text(entry, "why")?,
        source: source(entry)?,
    })
}

fn stop(entry: &Table) -> Read<Stop> {
    let when = match maybe(entry, "when") {
        Some("next release") => When::NextRelease,
        Some(other) => return Err(format!("when is \"{other}\"?")),
        None => When::Day(day(entry.get("when")).ok_or_else(|| format!("no day in {entry}"))?),
    };
    let stops = entry.get("stops").and_then(Value::as_table);
    let stops = stops.ok_or_else(|| format!("no stops in {entry}"))?;
    Ok(Stop {
        change: Change {
            who: text(entry, "who")?,
            when,
            source: source(entry)?,
        },
        algorithm: maybe(stops, "algorithm").map(str::to_owned),
        written: match maybe(stops, "written") {
            Some(one) => vec![one.to_owned()],
            None => list(stops, "written"),
        },
        role: role(stops)?,
        only: match text(stops, "only")?.as_str() {
            "public" => Only::Public,
            "public root" => Only::PublicRoot,
            "ssh client" => Only::SshClient,
            "ssh server" => Only::SshServer,
            host if host.contains('.') => Only::Host(host.to_owned()),
            other => return Err(format!("only for \"{other}\"?")),
        },
        mail: stops
            .get("mail")
            .and_then(Value::as_bool)
            .unwrap_or_default(),
    })
}

fn signing(entry: &Table) -> Read<Signing> {
    Ok(Signing {
        who: text(entry, "who")?,
        from: day(entry.get("from")).ok_or_else(|| format!("no from in {entry}"))?,
        algorithm: text(entry, "algorithm")?,
        source: source(entry)?,
    })
}

fn lifetime(entry: &Table) -> Read<Lifetime> {
    let days = entry.get("days").and_then(Value::as_integer);
    Ok(Lifetime {
        from: day(entry.get("from")).ok_or_else(|| format!("no from in {entry}"))?,
        days: days.ok_or_else(|| format!("no days in {entry}"))?,
        source: source(entry)?,
    })
}

fn product(entry: &Table) -> Read<Product> {
    source(entry)?;
    let addresses = list(entry, "addresses");
    let range = |text: &String| Range::parse(text).ok_or_else(|| format!("{text} is no range"));
    Ok(Product {
        name: text(entry, "name")?,
        kind: match text(entry, "kind")?.as_str() {
            "library" => ProductKind::Library,
            "web" => ProductKind::Web,
            "smtp" => ProductKind::Smtp,
            "imap" => ProductKind::Imap,
            "acme" => ProductKind::Acme,
            "provider" => ProductKind::Provider,
            "service" => ProductKind::Service,
            "ssh" => ProductKind::Ssh,
            other => return Err(format!("no kind is called {other}")),
        },
        hosts: list(entry, "hosts"),
        addresses: addresses.iter().map(range).collect::<Read<_>>()?,
        greeting: maybe(entry, "greeting").map(str::to_owned),
        recipes: each(entry, "fix", recipe)?,
    })
}

fn recipe(entry: &Table) -> Read<Recipe> {
    let lines = entry.get("lines").and_then(Value::as_array);
    let version = |key| match maybe(entry, key) {
        Some(text) => match read_version(text) {
            Some(version) => Ok(Some(version)),
            None => Err(format!("{text} is no version")),
        },
        None => Ok(None),
    };
    let kind = |word: &str| {
        let mut kinds = Kind::ALL.into_iter();
        let kind = kinds.find(|kind| kind.word() == word);
        kind.ok_or_else(|| format!("no kind of fix is called {word}"))
    };
    let risk = |word: &str| {
        let mut risks = Risk::ALL.into_iter();
        let risk = risks.find(|risk| risk.word() == word);
        risk.ok_or_else(|| format!("no risk is called {word}"))
    };
    Ok(Recipe {
        topics: list(entry, "topics"),
        from: version("from")?,
        before: version("before")?,
        system: maybe(entry, "system").map(str::to_owned),
        kind: maybe(entry, "kind").map(kind).transpose()?,
        risk: maybe(entry, "risk").map(risk).transpose()?,
        place: or_empty(entry, "where"),
        say: or_empty(entry, "say"),
        lines: lines.into_iter().flatten().map(line).collect::<Read<_>>()?,
        then: list(entry, "then"),
        undo: or_empty(entry, "undo"),
        source: source(entry)?,
    })
}

fn client(entry: &Table) -> Read<Client> {
    Ok(Client {
        name: text(entry, "name")?,
        version: text(entry, "version")?,
        key_exchanges: list(entry, "key_exchanges"),
        host_keys: list(entry, "host_keys"),
        ciphers: list(entry, "ciphers"),
        macs: list(entry, "macs"),
        source: source(entry)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::look::names;

    #[test]
    fn a_star_is_any_text() {
        for (pattern, text) in [
            ("abc", "abc"),
            ("TLS_RSA_*", "TLS_RSA_WITH_RC4_128_SHA"),
            ("*ssh-*", "x509v3-ssh-rsa"),
            ("*.github.com", "ssh.github.com"),
            ("*.elb.*.amazonaws.com", "a-1.elb.eu-west-1.amazonaws.com"),
            ("*", ""),
        ] {
            assert!(matches(pattern, text), "{pattern} {text}");
        }
        for (pattern, text) in [
            ("abc", "abcd"),
            ("abc", "ab"),
            ("*.github.com", "github.com"),
            ("*.github.com", "github.com.evil.example"),
            ("TLS_RSA_*", "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
            ("a*b*c", "acb"),
            ("aa*aa", "aaa"),
        ] {
            assert!(!matches(pattern, text), "{pattern} {text}");
        }
    }

    #[test]
    fn a_range_holds_its_addresses() {
        let range = |text| Range::parse(text).expect(text);
        let address = |text: &str| text.parse::<IpAddr>().expect(text);
        for (text, inside, outside) in [
            ("104.16.0.0/13", "104.23.255.255", "104.24.0.0"),
            ("1.2.3.4/32", "1.2.3.4", "1.2.3.5"),
            ("2606:4700::/32", "2606:4700:ffff::1", "2606:4701::"),
            ("::1/128", "::1", "::2"),
        ] {
            assert!(range(text).contains(address(inside)));
            assert!(!range(text).contains(address(outside)));
        }
        assert!(range("0.0.0.0/0").contains(address("9.9.9.9")));
        assert!(range("104.16.0.0/13").contains(address("::ffff:104.16.0.1")));
        assert!(!range("0.0.0.0/0").contains(address("::1")));
        for broken in ["1.2.3.4", "1.2.3.4/33", "x/8", "::/129", "1.2.3.4/-1"] {
            assert_eq!(Range::parse(broken), None, "{broken}");
        }
    }

    #[test]
    fn a_name_can_have_a_size() {
        let rules = Rules::load().expect("rules");
        let named = |name| {
            rules
                .algorithm(name)
                .map(|(known, size)| (known.name.as_str(), size))
        };
        assert_eq!(named("RSA-2048"), Some(("RSA", Some(2048))));
        assert_eq!(named("RSA"), Some(("RSA", None)));
        // The number is a part of these names.
        assert_eq!(named("P-256"), Some(("P-256", None)));
        assert_eq!(named("SHA-1"), Some(("SHA-1", None)));
        for unknown in ["SHA-3", "P-255", "RSA-", "RSA-x", "", "-", "Ed25519-2048"] {
            assert_eq!(named(unknown), None, "{unknown}");
        }
        for (word, name) in [
            ("prime256v1", "P-256"),
            ("P256", "P-256"),
            ("rsa", "RSA"),
            ("rsa-2048", "RSA-2048"),
            ("tls 1.0", "TLS 1.0"),
            ("x25519mlkem768", "X25519MLKEM768"),
        ] {
            assert_eq!(rules.meant(word).as_deref(), Some(name), "{word}");
        }
        assert_eq!(rules.meant("example.com"), None);
    }

    /// No two rules answer to the same name, and each claim is about a name that exists.
    #[test]
    fn names_are_clear() {
        let rules = Rules::load().expect("rules");
        let mut seen: Vec<String> = Vec::new();
        for known in &rules.algorithms {
            assert!(!(known.falls_to_quantum && known.is_post_quantum));
            for name in std::iter::once(&known.name).chain(&known.also) {
                let name = name.to_lowercase();
                assert!(!seen.contains(&name), "{name} has two rules");
                seen.push(name);
            }
        }
        for claim in rules.weak.iter().chain(&rules.old) {
            assert!(!claim.algorithms.is_empty(), "{claim:?}");
            for name in &claim.algorithms {
                assert!(rules.algorithm(name).is_some(), "{name}");
            }
        }
        for stop in &rules.stops {
            let algorithm = stop.algorithm.iter();
            assert!(stop.algorithm.is_some() == stop.written.is_empty());
            for name in algorithm {
                assert!(rules.algorithm(name).is_some(), "{name}");
            }
        }
    }

    /// What `look` can name, the rules know.
    #[test]
    fn every_name_of_a_protocol_has_a_rule() {
        let rules = Rules::load().expect("rules");
        let mut found: Vec<String> = Vec::new();
        for (_, suite) in names::TLS13_SUITES {
            found.extend(names::suite_parts(suite).into_iter().map(|part| part.0));
        }
        for (_, suite) in names::USUAL_SUITES.iter().chain(&names::WEAK_SUITES) {
            found.extend(names::suite_parts(suite).into_iter().map(|part| part.0));
        }
        let groups = (0..=u16::MAX).filter_map(names::group);
        found.extend(groups.map(|(name, _)| name.to_owned()));
        let versions = (0..=u16::MAX).filter_map(names::version);
        found.extend(versions.map(str::to_owned));
        let client = &rules.client;
        let parts = [
            client
                .key_exchanges
                .iter()
                .map(|name| names::ssh_key_exchange(name))
                .collect::<Vec<_>>(),
            client
                .host_keys
                .iter()
                .map(|name| names::ssh_host_key(name))
                .collect(),
            client
                .ciphers
                .iter()
                .map(|name| names::ssh_cipher(name))
                .collect(),
            client
                .macs
                .iter()
                .map(|name| names::ssh_mac(name))
                .collect(),
        ];
        for parts in parts.into_iter().flatten() {
            found.extend(parts.expect("a known name").into_iter().map(|part| part.0));
        }
        assert!(found.len() > 100);
        for name in found {
            assert!(rules.algorithm(&name).is_some(), "{name} has no rule");
        }
    }

    /// A recipe with a topic that no fix has would never be printed.
    #[test]
    fn every_recipe_says_what_to_do() {
        let rules = Rules::load().expect("rules");
        let recipes = rules.products.iter().flat_map(|product| &product.recipes);
        for recipe in recipes {
            assert!(!recipe.topics.is_empty(), "{recipe:?}");
            for topic in &recipe.topics {
                assert!(crate::fix::TOPICS.contains(&topic.as_str()), "{topic}");
            }
            let sentence = [&recipe.place, &recipe.say];
            assert!(sentence.iter().any(|text| !text.is_empty()), "{recipe:?}");
            let ends = |text: &&String| text.ends_with(['.', ':']);
            assert!(!sentence.iter().any(ends), "{recipe:?}");
        }
    }

    #[test]
    fn a_version_is_read_and_compared() {
        for (text, version) in [
            ("9.6p1 Ubuntu-3ubuntu13", Some((9, 6))),
            ("10.7", Some((10, 7))),
            ("2025.87", Some((2025, 87))),
            ("9", Some((9, 0))),
            ("for_Windows_9.5", None),
            ("99999999999.1", None),
            ("", None),
        ] {
            assert_eq!(read_version(text), version, "{text}");
        }
        assert!((9, 9) < (10, 0) && (10, 0) < (10, 7));

        let rules = Rules::load().expect("rules");
        let version = |name: &str, greeting| {
            let product = rules.products.iter().find(|product| product.name == name);
            product.and_then(|product| product.version(greeting))
        };
        let ubuntu = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13";
        assert_eq!(version("OpenSSH", ubuntu), Some((9, 6)));
        assert_eq!(version("OpenSSH", "SSH-1.99-OpenSSH_3.9p1"), Some((3, 9)));
        assert_eq!(version("OpenSSH", "SSH-2.0-dropbear_2024.86"), None);
        assert_eq!(
            version("Dropbear", "SSH-2.0-dropbear_2024.86"),
            Some((2024, 86))
        );
        assert_eq!(version("Go", "SSH-2.0-Go"), None);
    }

    #[test]
    fn every_source_is_a_link() {
        let rules = Rules::load().expect("rules");
        let claims = rules
            .weak
            .iter()
            .chain(&rules.old)
            .map(|claim| &claim.source);
        for source in rules
            .algorithms
            .iter()
            .map(|known| &known.source)
            .chain(claims)
        {
            assert!(source.url.starts_with("https://"), "{source:?}");
        }
        assert!(rules.days().all(|day| day <= rules.read));
    }
}
