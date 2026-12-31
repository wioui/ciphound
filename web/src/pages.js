// The pages. No script, no outside resource, and every value goes through `escape`.

/** Where to get the program, for the notes: a note shows its words as they are, with no link. */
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
<link rel="stylesheet" href="/css/site.0acc379a.css">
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
<footer><a href="/">The first page</a></footer>
</main>`,
  );
}
