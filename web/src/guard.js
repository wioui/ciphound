// What the website accepts to look at: the name of a public site, on port 443.
//
// The probe checks the same things again, in Rust (src/bin/probe.rs): keep both the same.

/** The ends of names that are never a public site. */
const CLOSED = new Set([
  "alt", "arpa", "internal", "invalid", "local", "localhost", "onion", "test",
]);

/**
 * The programs that index a page, copy it, show a piece of it, or read it for an AI, by the name
 * that they give. A program can lie: the secret of the link is what keeps a result private.
 * "Cubot" makes phones.
 */
const CRAWLERS = new RegExp(
  "(?<!cu)bot|crawl|spider|slurp|scrap|archiv|preview|whatsapp|facebookexternal|meta-external|" +
    "googleother|google-|gpt|openai|claude|anthropic|perplexity|cohere|mistral|gemini|omgili|" +
    "diffbot|headless|-user\\b|-agent\\b",
  "i",
);

export function isCrawler(agent) {
  return CRAWLERS.test(agent ?? "");
}

/** No real name ends with a number. An address does, in each of its forms: 127.1, 0x7f.0.0.1. */
const END = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

/**
 * The name of the site that a visitor typed, in lower case, or null.
 * "example.com", "https://example.com/path" and "example.com:443" are the same site.
 */
export function cleanHost(input) {
  if (typeof input !== "string" || input.length > 2000) return null;
  let text = input.trim().toLowerCase();
  const scheme = text.match(/^[a-z][a-z0-9+.-]*:\/\//);
  if (scheme) {
    if (scheme[0] !== "https://" && scheme[0] !== "http://") return null;
    text = text.slice(scheme[0].length);
  }
  text = text.split(/[/?#]/, 1)[0];
  const colon = text.lastIndexOf(":");
  if (colon >= 0) {
    // The probe only asks port 443: another port would be a way to look around a network.
    if (text.slice(colon + 1) !== "443") return null;
    text = text.slice(0, colon);
  }
  if (text.endsWith(".")) text = text.slice(0, -1);
  // "@", "[", ":" and spaces stop here: user@host and [::1] are not names.
  if (text.length > 253 || !/^[a-z0-9.-]+$/.test(text)) return null;
  const labels = text.split(".");
  if (labels.length < 2) return null;
  for (const label of labels) {
    if (label === "" || label.length > 63 || label.startsWith("-") || label.endsWith("-")) {
      return null;
    }
  }
  const end = labels[labels.length - 1];
  if (!END.test(end) || CLOSED.has(end)) return null;
  return text;
}

/** The four numbers of an IPv4 address, or null. Only the usual form: 010.0.0.1 is refused. */
function parse4(text) {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  const numbers = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part) || Number(part) > 255) return null;
    numbers.push(Number(part));
  }
  return numbers;
}

/** The eight groups of an IPv6 address, or null. */
function parse6(text) {
  const halves = text.toLowerCase().split("::");
  if (halves.length > 2) return null;
  const read = (half, isEnd) => {
    const groups = [];
    const parts = half === "" ? [] : half.split(":");
    for (const [at, part] of parts.entries()) {
      if (/^[0-9a-f]{1,4}$/.test(part)) {
        groups.push(parseInt(part, 16));
        continue;
      }
      // The last 32 bits can be written as IPv4: ::ffff:10.0.0.1
      const four = isEnd && at === parts.length - 1 ? parse4(part) : null;
      if (!four) return null;
      groups.push(four[0] * 256 + four[1], four[2] * 256 + four[3]);
    }
    return groups;
  };
  const left = read(halves[0], halves.length === 1);
  const right = halves.length === 2 ? read(halves[1], true) : [];
  if (!left || !right) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

function isPublic4([a, b, c]) {
  // This network, private, loopback, then multicast, reserved and broadcast.
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  // Carrier NAT.
  if (a === 100 && b >= 64 && b < 128) return false;
  // Link-local.
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b < 32) return false;
  // Private, protocol assignments, documentation, old 6to4 relays.
  if (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99))) {
    return false;
  }
  // Benchmarks and documentation.
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

/**
 * Only global unicast, 2000::/3. That leaves out loopback, link-local, unique local, multicast,
 * and every form that carries an IPv4 address, such as ::ffff:10.0.0.1 and 64:ff9b::a00:1.
 */
function isPublic6([first, second]) {
  if ((first & 0xe000) !== 0x2000) return false;
  // Teredo and other protocol assignments, 6to4, and the two documentation ranges.
  if (first === 0x2001 && (second < 0x0200 || second === 0x0db8)) return false;
  if (first === 0x2002) return false;
  if (first === 0x3fff && second < 0x1000) return false;
  return true;
}

/** True only for the text of an address of the open Internet. */
export function isPublicAddress(address) {
  if (typeof address !== "string" || address.length > 45) return false;
  const four = parse4(address);
  if (four) return isPublic4(four);
  const six = parse6(address);
  return six !== null && isPublic6(six);
}

/**
 * The address to look at, from the answers of DNS, or null.
 *
 * One address that is not public refuses the whole name. A name that mixes public and private
 * addresses is how a site makes a visitor of today reach a private machine tomorrow.
 */
export function pickAddress(answers) {
  let first = null;
  for (const answer of Array.isArray(answers) ? answers : []) {
    // A and AAAA. A CNAME is only the way to them.
    if (answer?.type !== 1 && answer?.type !== 28) continue;
    if (!isPublicAddress(answer.data)) return null;
    first ??= answer.data;
  }
  return first;
}

/**
 * What counts as one visitor: an IPv4 address, or the first half of an IPv6 address. A home has
 * the whole second half for itself, so a full address would never reach the limit.
 */
export function visitorOf(address) {
  const text = typeof address === "string" ? address : "";
  const six = parse4(text) ? null : parse6(text);
  if (six) return six.slice(0, 4).map((group) => group.toString(16)).join(":");
  return text.slice(0, 64);
}

/**
 * The network of an IPv6 address, or null. A server can be given 65,536 first halves, which would be
 * as many visitors. They share the first three groups. Many homes can share an IPv4 address too, and
 * there `visitorOf` already counts them as one.
 */
export function networkOf(address) {
  const text = typeof address === "string" ? address : "";
  const six = parse4(text) ? null : parse6(text);
  return six && `${six.slice(0, 3).map((group) => group.toString(16)).join(":")}::/48`;
}

/**
 * True when the owner of this address asked to be left out. Anybody can make a name that leads to
 * it, so its own name is not enough.
 */
export function isAddressLeftOut(address, list) {
  const written = String(list ?? "").toLowerCase().split(/[\s,]+/).filter(isPublicAddress);
  return written.some((it) => visitorOf(it) === visitorOf(address));
}

/** True when the owner of this site, or of the site above it, asked to be left out. */
export function isLeftOut(host, list) {
  const names = String(list ?? "").toLowerCase().split(/[\s,]+/);
  return names.some((name) => name !== "" && (host === name || host.endsWith(`.${name}`)));
}
