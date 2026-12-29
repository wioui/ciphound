// The pages. No script, no outside resource, and every value goes through `escape`.

const PROGRAM = "https://github.com/wioui/ciphound";

// The colors of the report, so that the frame and the report look like one page.
const STYLE = `
:root{color-scheme:light dark;--text:#1b1b1f;--soft:#5c5c66;--line:#dcdce2;--back:#fff;
--field:#fff;--link:#0b57d0;--button:#1b1b1f;--on-button:#fff}
@media (prefers-color-scheme:dark){:root{--text:#e6e6ea;--soft:#a5a5b0;--line:#38383f;
--back:#16161a;--field:#202027;--link:#8ab4f8;--button:#e6e6ea;--on-button:#16161a}}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:var(--back);color:var(--text);
font:16px/1.55 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;overflow-wrap:anywhere}
main{margin:0 auto;max-width:40rem;padding:3rem 1.25rem}
h1{font-size:1.6rem;margin:0}
h2{font-size:1.1rem;margin:2rem 0 .4rem}
p{margin:.5rem 0}
a{color:var(--link)}
.soft{color:var(--soft);font-size:.9rem}
.lead{font-size:1.15rem;margin:.2rem 0 2rem}
label{display:block;font-weight:600;margin-bottom:.4rem}
.row{display:flex;gap:.5rem}
input{flex:1;min-width:0;font:inherit;color:inherit;background:var(--field);
border:1px solid var(--line);border-radius:6px;padding:.6rem .7rem}
button{font:inherit;font-weight:600;cursor:pointer;color:var(--on-button);
background:var(--button);border:1px solid var(--button);border-radius:6px;padding:.6rem 1rem}
button.quiet{color:var(--text);background:transparent;border-color:var(--line);font-weight:400}
form{margin:0}
.what{margin-top:2.5rem}
footer{margin-top:2.5rem;padding-top:1rem;border-top:1px solid var(--line)}
.frame{display:flex;flex-direction:column;height:100vh;height:100dvh}
.bar{display:flex;flex-wrap:wrap;gap:.6rem 1rem;align-items:center;justify-content:space-between;
padding:.8rem 1.25rem;border-bottom:1px solid var(--line)}
.bar h1{font-size:1.15rem}
.bar p{margin:0}
iframe{flex:1;min-height:0;width:100%;border:0}
`.replaceAll("\n", "");

/** Text from outside, as text: in an element and in an attribute. */
export function escape(value) {
  const codes = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  return String(value).replace(/[&<>"']/g, (found) => codes[found]);
}

function page(title, body) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escape(title)}</title>
<style>${STYLE}</style>
</head>
<body>
${body}
</body>
</html>
`;
}

const MONTHS = [
  "January", "February", "March", "April", "May", "June",
  "July", "August", "September", "October", "November", "December",
];

/** "2026-12-29" as "29 December 2026", the way the report writes a day. */
function long(day) {
  const [year, month, date] = String(day).split("-").map(Number);
  const name = MONTHS[month - 1];
  return name && date ? `${date} ${name} ${year}` : String(day);
}

const FORM = `<form method="post" action="/look">
<label for="host">The name of a site</label>
<div class="row">
<input id="host" name="host" type="text" inputmode="url" placeholder="example.com" required
maxlength="2000" autocapitalize="none" autocomplete="off" autocorrect="off" spellcheck="false">
<button type="submit">Look</button>
</div>
<p class="soft">A look takes a few seconds. The result is private: only its link opens it.</p>
</form>`;

export function home() {
  return page(
    "ciphound: what does this site use, and what stops working next?",
    `<main>
<h1>ciphound</h1>
<p class="lead">What does this site use, and what stops working next?</p>
${FORM}
<div class="what">
<p>Old cryptography stops, one algorithm after the other, and post-quantum takes its place.
ciphound shows what a site uses, the day it stops working, and the exact change.
The program does the same for your machine, your projects and your CBOM.</p>
<p><a href="${PROGRAM}">Get the program</a></p>
</div>
<footer class="soft"><a href="/about">Who asks, what is sent, and how to be left out</a></footer>
</main>`,
  );
}

export function about(contact) {
  const address = String(contact ?? "").trim();
  let write = "<strong>No address is set on this copy of the website.</strong>";
  if (/^[^\s@]+@[^\s@]+$/.test(address)) {
    write = `Write to <a href="mailto:${escape(address)}">${escape(address)}</a>, with the name of
the site.`;
  } else if (address !== "") {
    write = `Write to ${escape(address)}, with the name of the site.`;
  }
  return page(
    "ciphound: who asks, and what is sent",
    `<main>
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
<p>${write} ciphound will not look at it again.</p>

<h2>Results</h2>
<p>A result is private. Its address holds a random secret, and nobody can open it without the
link. Search engines are told to leave. A button erases it, and every result is erased after 30
days. There is no list of the sites that people asked for, and no ranking.</p>

<h2>What is kept</h2>
<p>The name of the site, its result and the day. To limit the looks of one visitor, ciphound
keeps a salted hash of the address of the visitor, for one day. It never keeps the address
itself. This website runs at Cloudflare, which sees its requests as any host does.</p>

<h2>The program</h2>
<p>The program asks from your own machine, and keeps nothing between two runs:
<a href="${PROGRAM}">${PROGRAM}</a></p>

<footer class="soft"><a href="/">Look at a site</a></footer>
</main>`,
  );
}

/**
 * Our frame around the report. The report is a whole document made by our own program. It still
 * goes in a closed frame: nothing in it can run, or reach this page.
 */
export function result(secret, host, day, report) {
  // Links to the sources open in a new tab: the frame itself may not leave this page.
  const framed = String(report).replace("<head>", '<head>\n<base target="_blank">');
  const allowed = "allow-popups allow-popups-to-escape-sandbox allow-downloads";
  return page(
    `${host}: cryptography`,
    `<div class="frame">
<header class="bar">
<div>
<h1>${escape(host)}</h1>
<p class="soft">Looked on ${escape(long(day))}. Only this link opens this result. It is erased
after 30 days. <a href="/">Look at another site</a></p>
</div>
<form method="post" action="/r/${escape(secret)}/erase">
<button class="quiet" type="submit">Erase this result</button>
</form>
</header>
<iframe title="The report of ${escape(host)}"
sandbox="${allowed}" srcdoc="${escape(framed)}"></iframe>
</div>`,
  );
}

/** A short page: what happened, what to do, and the way back. */
export function note(title, text, again = "Look at a site") {
  return page(
    `ciphound: ${title}`,
    `<main>
<h1>${escape(title)}</h1>
<p class="lead">${escape(text)}</p>
<p><a href="/">${escape(again)}</a> · <a href="${PROGRAM}">Get the program</a></p>
</main>`,
  );
}
