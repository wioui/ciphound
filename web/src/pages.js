// The pages. No script, no outside resource, and every value goes through `escape`.

/** Where to get the program: the one line that a page says of it. */
export const GET = 'It is on <a href="https://github.com/wioui/ciphound/releases/latest">GitHub</a>, for Linux and macOS.';

/** The same line as text, for the notes: a note shows its words as they are, with no link. */
export const GET_TEXT = "The program is on GitHub, for Linux and macOS.";

/** Text from outside, as text: in an element and in an attribute. */
export function escape(value) {
  const codes = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  return String(value).replace(/[&<>"']/g, (found) => codes[found]);
}

function page(title, body, head = "") {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escape(title)}</title>
${head}<link rel="icon" type="image/svg+xml" href="/img/icon.8470b849.svg">
<link rel="stylesheet" href="/css/site.ef66a541.css">
</head>
<body>
${body}
</body>
</html>
`;
}

/** The same form as the one of the first page. A page that says no has what was typed in it. */
export function form(typed = "") {
  const value = typed ? ` value="${escape(String(typed).slice(0, 2000))}"` : "";
  return `<form class="search" method="post" action="/look">
<label for="host">The name of a site</label>
<div class="row pixels">
<input id="host" name="host" type="text" inputmode="url" placeholder="example.com" required maxlength="2000" autocapitalize="none" autocomplete="off" autocorrect="off" spellcheck="false"${value}>
<button type="submit">Look</button>
</div>
</form>`;
}

const MONTHS = [
  "January", "February", "March", "April", "May", "June",
  "July", "August", "September", "October", "November", "December",
];

/** A time as "29 December 2026 at 16:05 UTC": the report writes its day in the same way. */
function moment(time) {
  const text = new Date(time).toISOString();
  const [year, month, day] = text.slice(0, 10).split("-").map(Number);
  const words = `${day} ${MONTHS[month - 1]} ${year} at ${text.slice(11, 16)} UTC`;
  return `<time datetime="${text}">${words}</time>`;
}

export function about(contact) {
  const address = String(contact ?? "").trim();
  let mail = "<strong>no address is set on this copy of the website</strong>";
  if (/^[^\s@]+@[^\s@]+$/.test(address)) {
    mail = `<a href="mailto:${escape(address)}">${escape(address)}</a>`;
  } else if (address !== "") {
    mail = escape(address);
  }
  return page(
    "ciphound: who asks, and what is sent",
    `<main class="plain">
<a class="brand" href="/"><img src="/img/icon.8470b849.svg" alt="" width="40" height="40">ciphound</a>
<h1>Who asks, and what is sent</h1>
<p class="lead">For the people who run a site, and for those who look at one here.</p>

<h2>Who asks</h2>
<p>Somebody typed the name of your site on this website. ciphound then looked at it, from a
container of ours. It is a program, not a person, and it is not an attack.</p>

<h2>What is sent</h2>
<p>About ten short connections to port 443, and to no other port. Each one sends the first
message of TLS, the one that every browser sends, to see which versions and algorithms the
server accepts. One of them finishes the handshake, to read the certificate, and stops there.</p>
<p>Nothing else is sent: no request for a page, no login, no password, nothing after the
handshake. A site gets one look a day: who asks again that day gets a copy of the same result.
Only a look that failed on our side can start again.</p>

<h2>How to be left out</h2>
<p>Write to ${mail}, with the name of the site. ciphound will not look at it again. Give its address
too, if other names lead to it.</p>

<h2>Results</h2>
<p>A result is private. Its address holds a random secret, and nobody can open it without the
link. A button erases it, and it is erased 24 hours after the look. There is no list of the sites
that people asked for, and no ranking.</p>
<p>Search engines and AI are told to stay out of the results, and a program that says it is one of
them gets a page that says no. A link that you publish can still be read by others: erase the
result first.</p>

<h2 id="data">What is kept, and your rights</h2>
<table>
<thead><tr><th scope="col">What</th><th scope="col">Why</th><th scope="col">Until</th></tr></thead>
<tbody>
<tr><th scope="row">The result: the name of the site, the report, the hour</th>
<td>To show it to who has the link</td><td>24 hours after the look, or when you erase it</td></tr>
<tr><th scope="row">The name of the site, alone</th>
<td>To ask a site once a day</td><td>The end of the day, in UTC</td></tr>
<tr><th scope="row">A salted hash of your address, and one of your network for IPv6</th>
<td>To limit the looks of one visitor</td><td>The end of the day, in UTC</td></tr>
</tbody>
</table>
<p>ciphound never keeps the address itself. There is no cookie and no tracker, and nothing is loaded
from another site.</p>
<p>What is erased is out of every page at once, and out of the database in ten minutes at most.
Cloudflare keeps a history of the database, to repair it, for 30 days at most. It cannot be turned
off, and no page opens it.</p>
<p>WELVET SASU is responsible for this data. The reason in law is its legitimate interest: to give
the answer that you ask for, and to stop one visitor from using this website to ask thousands of
sites. Cloudflare runs the website, the database and the DNS question for us, and sees the
requests as any host does. Nobody else receives anything, and nothing is sold.</p>
<p>Cloudflare, Inc. is in the United States, so this data can go there. The ground for that is the
EU-US Data Privacy Framework: Cloudflare says that it complies with it, in section 6.4 of its
<a href="https://www.cloudflare.com/cloudflare-customer-dpa/">agreement on data</a>.</p>
<p>You can ask to see, correct or erase what is about you, or say no to its use: write to ${mail},
with the link of the result. You can also complain to the
<a href="https://www.cnil.fr/">CNIL</a>, the French authority for data.</p>

<h2>The program</h2>
<p>The program asks from your own machine, and keeps nothing between two runs. ${GET}</p>

<h2 id="legal">Legal notice</h2>
<dl class="legal">
<div><dt>Publisher</dt><dd>WELVET SASU, SIREN 910 403 120, RCS Évry</dd></div>
<div><dt>Registered office</dt><dd>52 rue des Chênes, 91540 Mennecy, France</dd></div>
<div><dt>Share capital</dt><dd>€1,000</dd></div>
<div><dt>Director of publication</dt><dd>William Ogou</dd></div>
<div><dt>Contact</dt><dd>${mail}</dd></div>
<div><dt>Host</dt><dd>Cloudflare, Inc., 101 Townsend St., San Francisco, CA 94107, United States.
Telephone: +1 888 993 5273</dd></div>
</dl>

<footer><a href="/">Look at a site</a></footer>
</main>`,
  );
}

// --- a result ------------------------------------------------------------------------------------

const plural = (count, one, many) => `${count} ${count === 1 ? one : many}`;

/** One fact: its name, its answer, and what explains it. */
function fact(name, answer, more) {
  const text = more ? ` ${more}` : "";
  return `<div><dt>${name}</dt><dd><b>${answer}</b>${text}</dd></div>`;
}

function exchange({ state, algorithm, why }) {
  const answer = { yes: "post-quantum", no: "not post-quantum", unknown: "can't tell" }[state];
  const name = algorithm ? `${escape(algorithm)} (chosen)` : "";
  const reason = why ? `When only post-quantum was offered, ${escape(why)}.` : "";
  return fact("Key exchange", answer, [name, reason].filter(Boolean).join(". "));
}

const listed = (names) =>
  escape(names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : names.join(""));

/** A day of a report, as the page writes it. */
function long(day) {
  const [year, month, date] = day.split("-").map(Number);
  return `${date} ${MONTHS[month - 1]} ${year}`;
}

/** Will browsers still open it, and until when? */
function certificate({ state, day, names = [], who = [], by, why, signature }) {
  const [answer, more] = {
    ended: () => ["ended", `On ${long(day)}. Browsers refuse it.`],
    weak: () => ["weak today", listed(names)],
    private: () => [
      "not for browsers",
      "No public authority signed it. A browser refuses it, unless somebody added its authority.",
    ],
    "wrong name": () => ["not for this name", `It is the one of ${listed(names)}. Browsers refuse it.`],
    stops: () => [
      `stops on ${long(day)}`,
      `${listed(who)} ${who.length > 1 ? "refuse" : "refuses"} the ${listed(names)} key of ${escape(by)}, above it.`,
    ],
    unknown: () => ["can't tell", why ? sentence(why) : "The report says why."],
    none: () => ["no refusal announced", quantum(signature)],
  }[state]();
  return fact("Certificate", answer, more);
}

/** If the signatures of a certificate are post-quantum. Nothing refuses them for that today. */
function quantum({ state, algorithm, isAbove }) {
  if (state === "unknown") return "If it is post-quantum: can't tell.";
  const where = isAbove ? ", in an authority above it" : "";
  return `${escape(algorithm)}${where}: ${state === "yes" ? "post-quantum" : "not post-quantum yet"}.`;
}

const sentence = (text) => `${escape(text[0].toUpperCase() + text.slice(1))}.`;

function missing({ changes, waits, first, isNothing, isRefused, isDoubt, isChoice }) {
  const name = "What is missing";
  if (isNothing) return fact(name, "Nothing to change today", "");
  if (changes + waits === 0) {
    const more = isRefused
      ? "But browsers refuse the certificate."
      : isDoubt
        ? "But something could not be read."
        : "But something is weak, or stops.";
    return fact(name, "no change found", `${more} <a href="#report">The report says what.</a>`);
  }
  const waiting = `${plural(waits, "waits", "wait")} for someone else`;
  const mine = isChoice
    ? `${plural(changes, "change", "changes")}, your call`
    : plural(changes, "change to make", "changes to make");
  const [answer, rest] = changes === 0 ? [waiting, ""] : [mine, waiting];
  const more = waits > 0 && rest ? `${rest}. ` : "";
  return fact(name, answer, `${more}First: <a href="#report">${escape(first)}</a>`);
}

export function facts(found) {
  return `<dl class="facts">
${certificate(found.certificate)}
${exchange(found.exchange)}
${missing(found.missing)}
</dl>`;
}

/**
 * Our frame around the report. The report is a whole document made by our own program. It still
 * goes in a closed frame: nothing in it can run, or reach this page.
 */
export function result(secret, host, times, found, report) {
  // Links to the sources open in a new tab: the frame itself may not leave this page.
  // The other ones stay in it: only "about:srcdoc" is the address of the frame, and "#more" alone
  // would be a part of this page.
  const framed = String(report)
    .replace("<head>", '<head>\n<base target="_blank">')
    .replaceAll('<a href="#', '<a target="_self" href="about:srcdoc#');
  const allowed = "allow-popups allow-popups-to-escape-sandbox allow-downloads";
  const behind = found?.behind
    ? `<p class="behind"><strong>This is the answer of ${escape(found.behind)}, not of your
server.</strong></p>\n`
    : "";
  // He never stands next to bad news (src/report/whippet.rs): only when there is nothing to change.
  const whippet = found?.missing.isNothing
    ? '<img class="glad" src="/img/whippet.9b6c57f1.svg" alt="" width="88" height="64">\n'
    : "";
  return page(
    `${host}: cryptography`,
    `<main class="frame">
<header class="bar">
<div class="who">
${whippet}<div>
<h1>${escape(host)}</h1>
${behind}<p>Looked on ${moment(times.looked)}. Only this link opens this result, and it is erased on
${moment(times.erased)}. <a href="/">Look at another site</a></p>
</div>
</div>
<form method="post" action="/r/${escape(secret)}/erase">
<button class="quiet" type="submit">Erase this result</button>
</form>
</header>
${found ? `${facts(found)}\n` : ""}<iframe id="report" title="The report of ${escape(host)}"
sandbox="${allowed}" srcdoc="${escape(framed)}"></iframe>
</main>`,
    '<meta name="robots" content="noindex, nofollow, noarchive, nosnippet">\n',
  );
}

/** A short page: what happened, what to do, and the form again. No whippet: it can be bad news. */
export function note(title, text, typed) {
  return page(
    `ciphound: ${title}`,
    `<main class="plain">
<a class="brand" href="/">ciphound</a>
<h1>${escape(title)}</h1>
<p class="lead">${escape(text)}</p>
${form(typed)}
<footer><a href="/">The first page</a> · <a href="/about">Who asks, what is sent</a></footer>
</main>`,
  );
}
