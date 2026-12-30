// The three facts at the top of a result, read from the report that the program wrote.
//
// Nothing is judged here: an algorithm is post-quantum, weak or refused when the report says so. What
// the report does not say is a doubt, and a doubt is "unknown", never "yes".

const isCount = (value) => Number.isInteger(value) && value >= 0;

/** The facts of a report, or null when it cannot be read: then the report is shown alone. */
export function factsOf(json) {
  try {
    const report = JSON.parse(json);
    const { changes, waits } = report.summary;
    const site = report.ports.find((port) => port.service === "TLS");
    if (report.schema !== 1 || !isCount(changes) || !isCount(waits) || !site) return null;
    const chosen = site.uses.filter((use) => use.standing === "chosen");
    // Waiting, a use to change that has no fix, and a doubt: each one is something.
    const rest = ["weak", "stops", "readable_later", "cant_tell", "not_read"];
    const open = rest.filter((name) => report.summary[name] !== 0);
    const [first] = [...report.fixes, ...report.waits];
    const certificate = certificateOf(chosen, site.not_read, String(report.date));
    return {
      certificate,
      exchange: exchangeOf(chosen, site.not_read),
      missing: {
        changes,
        waits,
        first: first ? String(first.title) : null,
        // Nothing has to be done: only the owner of the site knows if it is wanted. What is weak or
        // stops is never only a choice.
        isChoice:
          changes > 0 &&
          report.fixes.every(
            (fix) => fix.risk === "your call" && fix.state !== "weak" && fix.state !== "stops",
          ),
        isNothing:
          changes === 0 && waits === 0 && open.length === 0 && certificate.state === "none",
        // The program looks at the cryptography, and has no change for a certificate like this.
        isRefused: ["ended", "private", "wrong name"].includes(certificate.state),
        isDoubt:
          open.includes("cant_tell") || open.includes("not_read") || certificate.state === "unknown",
      },
      // A CDN answers for itself, and not for the server behind it.
      behind: site.answers_for ? String(site.answers_for) : null,
    };
  } catch {
    return null;
  }
}

const DAY = /^\d{4}-\d\d-\d\d$/;

/** What the report could not read, when the certificate is a part of it. */
const ABOUT_CERTIFICATE = [
  "everything",
  "what a browser gets",
  "the certificate",
  "the authority of the certificate",
];

/**
 * What browsers do with the certificate, and when: the question of the first page. The worst comes
 * first, then a doubt. Only a certificate that was read whole gets "none".
 */
function certificateOf(chosen, notRead, today) {
  const uses = chosen.filter((use) => use.role === "signature" || use.role === "authority");
  const own = uses.find((use) => use.role === "signature")?.certificate;
  if (DAY.test(own?.ends) && own.ends < today) return { state: "ended", day: own.ends };
  const weak = uses.filter((use) => use.state === "weak");
  if (weak.length > 0) return { state: "weak", names: namesOf(weak) };
  if (own?.public === false) return { state: "private" };
  if (own?.wrong_name === true) return { state: "wrong name", names: [String(own.name)] };

  const days = uses.flatMap((use) =>
    (use.changes ?? [])
      .filter((change) => DAY.test(change.when))
      .map((change) => ({ use, who: String(change.who), day: change.when })),
  );
  if (days.length > 0) {
    const day = days.map((it) => it.day).sort()[0];
    const first = days.filter((it) => it.day === day);
    const { use } = first[0];
    return {
      state: "stops",
      day,
      names: namesOf(first.map((it) => it.use)),
      who: [...new Set(first.map((it) => it.who))],
      by: String(use.certificate?.name ?? ""),
    };
  }
  const doubt = notRead.find((it) => ABOUT_CERTIFICATE.includes(it.what));
  if (doubt) return { state: "unknown", why: String(doubt.reason) };
  const isDoubt = uses.some((use) => ["cant_tell", "stops"].includes(use.state));
  if (isDoubt || own?.public !== true) return { state: "unknown" };
  return { state: "none", signature: signatureOf(chosen) };
}

const namesOf = (uses) => [...new Set(uses.map((use) => String(use.algorithm)))];

/**
 * The key exchange that the server chose. It answers "no" by itself: what stays in doubt is only
 * the answer to a client that offers nothing else than post-quantum.
 */
function exchangeOf(chosen, notRead) {
  const uses = chosen.filter((use) => use.role === "key exchange");
  const doubt = notRead.find((it) => it.what === "post-quantum");
  const why = doubt ? { why: String(doubt.reason) } : {};
  const no = uses.find((use) => use.post_quantum === false);
  if (no) return { state: "no", algorithm: String(no.algorithm), ...why };
  const algorithm = uses.length > 0 ? String(uses[0].algorithm) : null;
  const isYes = !doubt && uses.length > 0 && uses.every((use) => use.post_quantum === true);
  return { state: isYes ? "yes" : "unknown", algorithm, ...why };
}

/** The certificate and the authorities above it: one that is not post-quantum is enough for "no". */
function signatureOf(chosen) {
  const uses = chosen.filter((use) => use.role === "signature" || use.role === "authority");
  const no = uses.filter((use) => use.post_quantum === false);
  const own = no.find((use) => use.role === "signature");
  if (own) return { state: "no", algorithm: String(own.algorithm) };
  if (no.length > 0) return { state: "no", algorithm: String(no[0].algorithm), isAbove: true };
  // A hash has no answer of its own. So each certificate needs one use that says yes.
  const yes = uses.filter((use) => use.post_quantum === true);
  const names = (list) => new Set(list.map((use) => use.certificate?.name));
  const isYes =
    yes.some((use) => use.role === "signature") &&
    names(yes).size === names(uses).size &&
    uses.every((use) => use.state !== "cant_tell");
  if (!isYes) return { state: "unknown", algorithm: null };
  return { state: "yes", algorithm: String(yes[0].algorithm) };
}
