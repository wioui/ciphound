// The first page, in a browser with JavaScript. Without it, the form does the same, and the ways to
// use the program are one under the other.

// --- while a look runs ---------------------------------------------------------------------------

/** What the website gives itself: PATIENCE in web/src/worker.js. */
const SECONDS = 45;

const field = document.querySelector(".field");
const search = document.querySelector(".search");
const button = search.querySelector("button");
const wait = document.getElementById("wait");

/** The name in what somebody typed. The website reads it again, and it is the judge. */
function nameIn(typed) {
  const name = typed.trim().replace(/^https?:\/\//i, "").split(/[/?#]/, 1)[0];
  return name.length > 60 ? `${name.slice(0, 60)}…` : name;
}

function stand() {
  field.classList.remove("is-looking");
  button.disabled = false;
  wait.textContent = "";
}

// The browser sends the form itself, as without this file: here he only runs.
search.addEventListener("submit", () => {
  const name = nameIn(search.elements.host.value);
  wait.textContent = `Looking at ${name}: up to ${SECONDS} seconds`;
  field.classList.add("is-looking");
  // One look is enough. The form is already on its way.
  button.disabled = true;
  // Who stops the page can ask again.
  setTimeout(stand, (SECONDS + 15) * 1000);
});

// "Back" can bring this page as it was left: still running.
addEventListener("pageshow", (event) => {
  if (event.persisted) stand();
});

// --- the ways to use the program, as tabs --------------------------------------------------------

const ways = document.querySelector(".ways");
const panels = [...ways.children];
const list = document.createElement("div");
list.setAttribute("role", "tablist");
list.setAttribute("aria-labelledby", "program-title");

const tabs = panels.map((panel, at) => {
  const title = panel.querySelector("h3");
  const tab = document.createElement("button");
  tab.type = "button";
  tab.id = `way-${at + 1}`;
  tab.textContent = title.textContent;
  tab.setAttribute("role", "tab");
  tab.addEventListener("click", () => choose(at));
  tab.addEventListener("keydown", (event) => {
    const last = panels.length - 1;
    const next = {
      ArrowDown: at === last ? 0 : at + 1,
      ArrowRight: at === last ? 0 : at + 1,
      ArrowUp: at === 0 ? last : at - 1,
      ArrowLeft: at === 0 ? last : at - 1,
      Home: 0,
      End: last,
    }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    choose(next);
    tabs[next].focus();
  });
  panel.id = `${tab.id}-text`;
  panel.setAttribute("role", "tabpanel");
  panel.setAttribute("aria-labelledby", tab.id);
  panel.tabIndex = 0;
  tab.setAttribute("aria-controls", panel.id);
  title.hidden = true;
  list.append(tab);
  return tab;
});

function choose(chosen) {
  tabs.forEach((tab, at) => {
    const isChosen = at === chosen;
    tab.setAttribute("aria-selected", String(isChosen));
    tab.tabIndex = isChosen ? 0 : -1;
    panels[at].hidden = !isChosen;
  });
}

ways.prepend(list);
ways.classList.add("is-tabs");
choose(0);
