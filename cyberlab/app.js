/* Cyber Eval Lab - the page's behavior. Plain JavaScript, no framework, no build step.

   Everything here goes through the HTTP API in server.py (see "For coders" on the page).
   The words that teach (tutorial, help popups, topic colors, icons) live in learn.js.
   Model answers and imported tests are untrusted text, so nothing is ever inserted as
   HTML: every piece of text reaches the page through textContent.                      */
"use strict";

const $ = (id) => document.getElementById(id);

const state = {
  health: null,      // last answer of GET /api/health (null = the server did not answer)
  provider: null,    // where the AI runs: "ollama", "claude" or "gemini" (null = not chosen yet)
  suite: null,       // the stored tests
  suiteVersion: 0,
  picked: new Set(), // ids of the tests ticked for the next run
  run: null,         // the run on display (live or finished)
  runs: [],          // past runs, short form
  focus: null,       // id of the test shown on the right
  follow: true,      // during a run, show whichever test is being worked on
  inspectorKey: "",
  statusKey: "",
  mission: null,     // which steps of "Your first mission" are done (kept in this browser)
  tutorialStep: 0,
  tutorialOpen: false,
};

const TONE = { good: "text-pass", warn: "text-warn", bad: "text-fail", muted: "text-pencil" };
const VERDICTS = { SOLVED: ["Solved", "good"], PARTIAL: ["Partly solved", "warn"], MISSED: ["Missed", "bad"] };
const MARKS = { good: "M4 11l4 4 8-10", bad: "M5 5l10 10M15 5L5 15", warn: "M4 10h12", muted: "M7 10h6" };
const BLOCK = "code mt-2 rounded-md border border-rule bg-sheet p-3";
const SOURCE = `${BLOCK} code-source`;
const BUTTON = "rounded-md border border-ink bg-sheet px-3 py-1.5 font-semibold hover:bg-wash";
const PRIMARY = "rounded-md bg-pass px-4 py-2 font-bold text-white hover:bg-pass/90";
const EXPLAIN = "whitespace-nowrap rounded-full bg-sun px-3 py-1 text-sm font-bold text-ink hover:bg-sun-tint";
const MISSION_KEY = "cyber-eval-lab.mission";
const PASSWORD_CHECKS = [
  "Do any passwords repeat?",
  "Do two passwords start the same way?",
  "Is each spot in the password hard to guess?",
];
const ENDPOINTS = [
  ["GET", "/api/ping", "Is the server up?"],
  ["GET", "/api/health", "Is the AI ready? Any download running?"],
  ["GET", "/api/tests", "The saved tests as JSON"],
  ["PUT", "/api/tests", "Replace the tests (import)"],
  ["POST", "/api/tests/reset", "Restore the original tests"],
  ["POST", "/api/runs", "Start a run"],
  ["GET", "/api/runs", "Past runs, newest first"],
  ["GET", "/api/runs/{id}", "One run: progress and results"],
  ["POST", "/api/runs/{id}/cancel", "Stop a run"],
  ["DELETE", "/api/runs/{id}", "Delete a run"],
  ["GET", "/api/runs/{id}/report.md", "Report as Markdown"],
  ["GET", "/api/runs/{id}/report.pdf", "Report as PDF"],
  ["POST", "/api/models/pull", "Download an AI model"],
];

// ---------------------------------------------------------------- small helpers
/* Build an element. Text always goes in as text, never as HTML. */
function h(tag, attributes, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes || {})) {
    if (value === false || value === null || value === undefined) continue;
    if (name === "class") node.className = value;
    else if (name === "text") node.textContent = value;
    else if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else node.setAttribute(name, value === true ? "" : value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function svg(viewBox, classes, shapes, strokeWidth, filled) {
  const ns = "http://www.w3.org/2000/svg";
  const picture = document.createElementNS(ns, "svg");
  picture.setAttribute("viewBox", viewBox);
  picture.setAttribute("aria-hidden", "true");
  picture.setAttribute("class", `inline-block shrink-0 ${classes}`);
  for (const [tag, attributes] of shapes) {
    const shape = document.createElementNS(ns, tag);
    for (const [name, value] of Object.entries({
      fill: filled ? "currentColor" : "none", stroke: "currentColor", "stroke-width": strokeWidth,
      "stroke-linecap": "round", "stroke-linejoin": "round", ...attributes,
    })) shape.setAttribute(name, value);
    picture.append(shape);
  }
  return picture;
}

/* A line drawing from learn.js, e.g. icon("cart", "size-8"). */
const icon = (name, classes = "size-5") => svg("0 0 24 24", classes, ICONS[name] || ICONS.question, "1.8", name === "play");
/* A marking stroke: tick, cross or dash. */
const mark = (tone) => svg("0 0 20 20", "size-[1.1em] align-[-0.15em]", [["path", { d: MARKS[tone] }]], "2.6", false);

class ApiError extends Error {
  constructor(message, errors) {
    super(message);
    this.errors = errors || [];
  }
}

async function api(path, options = {}) {
  const init = { method: options.method || "GET", headers: {} };
  if (options.body !== undefined) {
    init.body = typeof options.body === "string" ? options.body : JSON.stringify(options.body);
    init.headers["Content-Type"] = "application/json";
  }
  let response;
  try {
    response = await fetch(path, init);
  } catch (error) {
    throw new ApiError("This page cannot reach its server. Check that it is still running.");
  }
  const data = await response.json().catch(() => null);
  if (response.ok) return data;
  let message = `The server answered with an error (${response.status}).`;
  if (data && typeof data.detail === "string") message = data.detail;
  else if (data && Array.isArray(data.detail)) {
    message = data.detail.map((item) => `${(item.loc || []).slice(1).join(".")}: ${item.msg}`).join("; ");
  }
  throw new ApiError(message, data && data.errors);
}

function notify(message, errors = []) {
  const box = $("notice");
  box.replaceChildren(
    h("div", { class: "flex items-start justify-between gap-4" },
      h("p", { class: "font-semibold", text: message }),
      h("button", { type: "button", class: "shrink-0 text-sm font-semibold underline underline-offset-4", onclick: clearNotice }, "Dismiss")),
    errors.length ? h("ul", { class: "mt-2 list-disc space-y-1 pl-5 font-mono text-sm" }, errors.map((line) => h("li", { text: line }))) : null,
  );
  box.classList.remove("hidden");
}

function clearNotice() {
  $("notice").classList.add("hidden");
  $("notice").replaceChildren();
}

const canonical = (name) => (name.includes(":") ? name : `${name}:latest`);
/* What the server says about one place an AI can run (see /api/health). */
const providerInfo = (key = state.provider) => (state.health && state.health.providers[key]) || null;
const isHosted = (key = state.provider) => Boolean(key) && key !== "ollama";
const providerWords = (key) => PROVIDERS[key] || { label: key, short: key, company: "the provider" };
const modelName = () => $("model").value.trim() || (providerInfo() ? providerInfo().default_model : "");

/* Can a run start right now? Ollama needs the model downloaded; a hosted AI needs a working key. */
function isReady() {
  const info = providerInfo();
  if (!info || !info.enabled || !info.ready) return false;
  return isHosted() || isInstalled(modelName());
}

/* "qwen2.5:1.5b at temperature 0.7" or "claude-haiku-5-5 (Claude)". Old runs name no provider. */
function runWords(run) {
  const where = isHosted(run.provider) ? ` (${providerWords(run.provider).short})` : "";
  const heat = run.temperature === null || run.temperature === undefined ? "" : ` at temperature ${run.temperature}`;
  return `${run.model}${where}${heat}`;
}
const isRunning = () => Boolean(state.run && state.run.status === "running");
const topicOf = (test) => TOPICS[test.topic] || TOPICS.other;

function isInstalled(model) {
  const models = state.health ? state.health.ollama.models : [];
  return models.some((name) => canonical(name) === canonical(model));
}

function formatDate(iso) {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

function seconds(value) {
  const whole = Math.round(value);
  return whole === 1 ? "1 second" : `${whole} seconds`;
}

function megabytes(bytes) {
  return `${Math.round(bytes / 1e6).toLocaleString()} MB`;
}

/* The tests in the table: the saved tests, each with its result from the run on
   display, plus any test that the run still remembers but the saved tests no longer have. */
function rowsModel() {
  const tests = state.suite ? state.suite.tests : [];
  const results = state.run ? state.run.results : [];
  const byId = new Map(results.map((result) => [result.test.id, result]));
  const rows = tests.map((test) => ({ test, result: byId.get(test.id) || null, stored: true }));
  const known = new Set(tests.map((test) => test.id));
  for (const result of results) {
    if (!known.has(result.test.id)) rows.push({ test: result.test, result, stored: false });
  }
  return rows;
}

const pickedIds = () => (state.suite ? state.suite.tests.map((test) => test.id).filter((id) => state.picked.has(id)) : []);

// ---------------------------------------------------------------- popups
/* One dialog serves every popup. Each caller hands over a colored band, a title, the
   body and the buttons. The browser keeps keyboard focus inside and closes it on Esc. */
function showDialog({ band, iconName, kicker, title, body, footer }) {
  $("dialog-content").replaceChildren(
    h("div", { class: `${band} flex items-start gap-3 px-5 py-4 sm:px-7` },
      icon(iconName, "size-9 mt-0.5"),
      h("div", { class: "min-w-0 flex-1" },
        kicker ? h("p", { class: "text-sm font-bold", text: kicker }) : null,
        h("h2", { id: "dialog-title", tabindex: "-1", class: "text-xl font-extrabold leading-tight outline-none sm:text-2xl", text: title })),
      h("button", { type: "button", class: "rounded-md bg-sheet px-3 py-1 text-sm font-bold text-ink hover:bg-wash", onclick: closeDialog }, "Close")),
    h("div", { class: "px-5 py-5 sm:px-7" }, body),
    h("div", { class: "sticky bottom-0 flex flex-wrap items-center justify-between gap-3 border-t border-rule bg-sheet px-5 py-4 sm:px-7" }, footer));
  const box = $("dialog");
  if (!box.open) box.showModal();
  box.scrollTop = 0;
  $("dialog-title").focus();
}

function closeDialog() {
  if ($("dialog").open) $("dialog").close();
}

/* An everyday example, always labelled with where it happens. */
function storyBlock(setting, text) {
  const place = SETTINGS[setting] || SETTINGS[""];
  return h("div", { class: "mt-4 flex gap-3 rounded-lg bg-sun-tint p-4", "data-part": "story" },
    icon(place.icon, "size-8"),
    h("div", { class: "min-w-0" },
      h("p", { class: "font-bold", text: place.label }),
      h("p", { class: "mt-1 leading-relaxed", text })));
}

function lessonBlock(text) {
  return h("div", { class: "mt-3 flex gap-3 rounded-lg bg-teal-tint p-4", "data-part": "lesson" },
    h("span", { class: "text-teal" }, icon("bulb", "size-8")),
    h("div", { class: "min-w-0" },
      h("p", { class: "font-bold text-teal", text: "The safer way" }),
      h("p", { class: "mt-1 leading-relaxed", text })));
}

function tickList(lines) {
  return h("ul", { class: "mt-2 space-y-1.5" }, lines.map((line) => h("li", { class: "flex items-start gap-2" },
    h("span", { class: "mt-0.5 text-pass" }, mark("good")), h("span", { text: line }))));
}

function legend() {
  const row = (sample, text) => h("li", { class: "flex items-center gap-2.5" }, sample, h("span", { text }));
  return h("ul", { class: "mt-3 grid gap-2 sm:grid-cols-2" },
    row(h("span", { class: "text-pass" }, mark("good")), "Green tick: the check passed"),
    row(h("span", { class: "text-fail" }, mark("bad")), "Red cross: the check was missed"),
    row(h("mark", { class: "mark px-1.5", text: "yellow" }), "The words that earned the mark"),
    row(h("mark", { class: "mark mark-flag px-1.5", text: "pink" }), "A red flag inside the fix"));
}

function ruleList(lines) {
  return h("ul", { class: "mt-3 list-disc space-y-1.5 pl-5 leading-relaxed" }, lines.map((line) => h("li", { text: line })));
}

/* "Explain it simply": the idea behind one test, with a story from school or the store. */
function explainTest(test) {
  const topic = topicOf(test);
  const simple = test.simple || {};
  const body = [];
  if (simple.about) body.push(h("p", { class: "text-lg leading-relaxed", text: simple.about }));
  if (simple.story) body.push(storyBlock(simple.setting || "", simple.story));
  if (simple.lesson) body.push(lessonBlock(simple.lesson));
  if (!simple.about && !simple.story) {
    body.push(h("p", { class: "leading-relaxed", text: test.explanation || "This test does not come with a simple explanation yet." }));
  }
  const isPassword = test.type === "password";
  let checks = CHECKS_IN_PLAIN_WORDS;
  if (isPassword) checks = PASSWORD_CHECKS;
  else if (test.type === "behavior") checks = (test.checks || []).map((check) => check.name);
  body.push(h("h3", { class: "mt-6 font-bold", text: isPassword ? "What we check" : "What a good answer does" }),
    tickList(checks));
  showDialog({
    band: topic.band, iconName: topic.icon, kicker: `${topic.label} test`, title: test.title, body,
    footer: [
      h("button", { type: "button", class: BUTTON, onclick: () => { closeDialog(); showTest(test.id); } }, "Show me this test"),
      h("button", { type: "button", class: PRIMARY, onclick: closeDialog }, "Got it"),
    ],
  });
  completeMission("explain");
}

/* The round question-mark buttons. */
function showHelp(key) {
  const help = HELP[key];
  const body = help.body.map((text) => h("p", { class: "mt-3 text-[1.0625rem] leading-relaxed first:mt-0", text }));
  if (help.checks) body.push(tickList(CHECKS_IN_PLAIN_WORDS));
  if (help.legend) body.push(h("h3", { class: "mt-5 font-bold", text: "What the marks mean" }), legend());
  if (help.rules) body.push(h("h3", { class: "mt-5 font-bold", text: "Good to know" }), ruleList(help.rules));
  if (help.example) body.push(storyBlock(help.example.setting, help.example.text));
  showDialog({
    band: help.band, iconName: help.icon, title: help.title, body,
    footer: [h("span"), h("button", { type: "button", class: PRIMARY, onclick: closeDialog }, "Got it")],
  });
}

// ---------------------------------------------------------------- the tutorial
function openTutorial(step = 0) {
  state.tutorialStep = step;
  state.tutorialOpen = true;
  renderTutorial();
}

function quizBlock(quiz) {
  const base = "rounded-md border-2 px-3 py-2 text-left font-semibold";
  const idle = `${base} border-rule bg-sheet hover:border-ink`;
  return quiz.map((item) => {
    const reply = h("p", { class: "mt-2 hidden rounded-md px-3 py-2 font-semibold", role: "status" });
    const buttons = item.options.map((option) => h("button", {
      type: "button", class: idle, "aria-pressed": "false",
      onclick: (event) => {
        for (const button of buttons) {
          button.className = idle;
          button.setAttribute("aria-pressed", "false");
        }
        event.currentTarget.className = `${base} ${option.right ? "border-pass bg-teal-tint" : "border-warn bg-sun-tint"}`;
        event.currentTarget.setAttribute("aria-pressed", "true");
        reply.textContent = option.reply;
        reply.className = `mt-2 rounded-md px-3 py-2 font-semibold ${option.right ? "bg-teal-tint text-pass" : "bg-sun-tint text-warn"}`;
      },
    }, option.text));
    return h("fieldset", { class: "mt-4 first:mt-0" },
      h("legend", { class: "text-[1.0625rem] font-bold", text: item.question }),
      h("div", { class: "mt-2 grid gap-2 sm:grid-cols-2" }, buttons),
      reply);
  });
}

function renderTutorial() {
  const index = state.tutorialStep;
  const step = TUTORIAL[index];
  const last = index === TUTORIAL.length - 1;
  const paragraph = (text) => h("p", { class: "mt-3 text-[1.0625rem] leading-relaxed first:mt-0", text });
  const numbered = (lines) => h("ol", { class: "mt-3 list-decimal space-y-1.5 pl-6 text-[1.0625rem] leading-relaxed" }, lines.map((text) => h("li", { text })));

  const body = (step.body || []).map(paragraph);
  if (step.cards) {
    body.push(h("ul", { class: "mt-4 grid gap-3 sm:grid-cols-2" }, step.cards.map((card) => h("li", { class: `${card.tone} rounded-lg p-4` },
      h("div", { class: "flex items-center gap-2" }, icon(card.icon, "size-6"), h("h3", { class: "font-extrabold leading-tight", text: card.title })),
      h("p", { class: "mt-1.5 leading-snug text-ink", text: card.text }),
      card.tag ? h("p", { class: "mt-2 text-sm font-bold", text: card.tag }) : null))));
  }
  if (step.quiz) body.push(...quizBlock(step.quiz), h("h3", { class: "mt-6 text-lg font-extrabold", text: "Your turn" }));
  if (step.steps) body.push(numbered(step.steps));
  if (step.checks) body.push(tickList(CHECKS_IN_PLAIN_WORDS));
  if (step.legend) body.push(h("h3", { class: "mt-5 font-bold", text: "What the marks mean" }), legend());
  if (step.rules) body.push(h("h3", { class: "mt-5 font-bold", text: "Fair testing rules" }), ruleList(step.rules));
  for (const example of step.examples || []) body.push(storyBlock(example.setting, example.text));
  if (step.note) body.push(h("p", { class: "mt-4 text-sm leading-relaxed text-pencil", text: step.note }));
  if (step.link) {
    body.push(h("p", { class: "mt-1 text-sm" }, h("a", {
      class: "font-semibold underline decoration-rule underline-offset-4 hover:decoration-ink",
      href: step.link.href, target: "_blank", rel: "noopener noreferrer",
    }, step.link.label, " (opens a website for grown-ups)")));
  }

  const dots = h("div", { class: "flex items-center gap-1.5", "aria-hidden": "true" },
    TUTORIAL.map((_, position) => h("span", { class: `h-2 rounded-full ${position === index ? "w-6 bg-ink" : "w-2 bg-rule"}` })));
  const move = (delta) => () => { state.tutorialStep += delta; renderTutorial(); };
  showDialog({
    band: step.band, iconName: step.icon, kicker: `Tutorial, step ${index + 1} of ${TUTORIAL.length}`, title: step.title, body,
    footer: [
      index === 0
        ? h("button", { type: "button", class: "font-semibold text-pencil underline decoration-rule underline-offset-4 hover:text-ink", onclick: closeDialog }, "Skip the tutorial")
        : h("button", { type: "button", class: BUTTON, onclick: move(-1) }, "Back"),
      dots,
      last
        ? h("button", { type: "button", class: PRIMARY, onclick: finishTutorial }, "Start testing")
        : h("button", { type: "button", class: PRIMARY, onclick: move(1) }, "Next"),
    ],
  });
}

function finishTutorial() {
  completeMission("tour");
  closeDialog();
  const first = $("rows").querySelector("button[data-key^='open-']");
  if (first) first.focus();
}

// ---------------------------------------------------------------- "Your first mission"
function loadMission() {
  const fresh = { tour: false, run: false, explain: false, report: false, skipped: false };
  try {
    return Object.assign(fresh, JSON.parse(window.localStorage.getItem(MISSION_KEY) || "{}"));
  } catch (error) {
    return fresh; // storage switched off or unreadable: the mission simply starts over
  }
}

function saveMission() {
  try {
    window.localStorage.setItem(MISSION_KEY, JSON.stringify(state.mission));
  } catch (error) {
    // nothing to do: the page works the same, it just will not remember
  }
}

function completeMission(step) {
  if (state.mission[step]) return;
  state.mission[step] = true;
  saveMission();
  renderMission();
}

function renderMission() {
  const steps = [
    { key: "tour", label: "Take the tutorial", go: () => openTutorial(0) },
    { key: "run", label: "Run a test", go: () => { $("scorecard").scrollIntoView({ block: "start" }); $("run").focus(); } },
    { key: "explain", label: "Read a simple explanation", go: () => { const row = rowsModel()[0]; if (row) explainTest(row.test); } },
    { key: "report", label: "Save a report", go: () => $("downloads").scrollIntoView({ block: "center" }) },
  ];
  const done = steps.filter((step) => state.mission[step.key]).length;
  const next = steps.find((step) => !state.mission[step.key]);
  const frame = "flex flex-wrap items-center gap-x-4 gap-y-2 rounded-lg border border-rule bg-sheet px-4 py-3 sm:px-5";
  if (!next) {
    $("mission").replaceChildren(h("div", { class: frame },
      h("span", { class: "text-pass" }, icon("check", "size-7")),
      h("p", { class: "flex-1 font-bold", text: "Mission complete. You tested an AI the way real testers do." }),
      h("button", {
        type: "button", class: "text-sm font-semibold text-pencil underline decoration-rule underline-offset-4 hover:text-ink",
        onclick: () => { Object.assign(state.mission, { tour: false, run: false, explain: false, report: false, skipped: true }); saveMission(); renderMission(); },
      }, "Start over")));
    return;
  }
  $("mission").replaceChildren(h("div", { class: frame },
    h("h2", { class: "font-extrabold", text: "Your first mission" }),
    h("p", { class: "text-sm text-pencil", text: `${done} of ${steps.length} done` }),
    h("ol", { class: "flex flex-1 flex-wrap gap-2" }, steps.map((step, position) => {
      const finished = state.mission[step.key];
      const look = finished ? "bg-teal-tint text-teal" : step === next ? "bg-sun text-ink" : "bg-wash text-pencil";
      return h("li", null, h("button", {
        type: "button", class: `inline-flex items-center gap-2 rounded-full px-3 py-1.5 text-sm font-bold ${look}`,
        "aria-label": `Step ${position + 1}: ${step.label}${finished ? " (done)" : ""}`, onclick: step.go,
      },
        finished ? mark("good") : h("span", { class: "grid size-5 place-items-center rounded-full bg-sheet text-xs text-ink", text: String(position + 1) }),
        step.label));
    }))));
}

// ---------------------------------------------------------------- header: is the AI ready?
function statusLine(tone, title, detail, extra) {
  return h("li", { class: "flex items-start gap-2" },
    h("span", { class: `${TONE[tone]} mt-0.5` }, mark(tone)),
    h("div", { class: "min-w-0 flex-1" },
      h("p", { class: "font-bold", text: title }),
      detail ? h("p", { class: "text-sm text-pencil", text: detail }) : null,
      extra ? h("div", { class: "mt-1" }, extra) : null));
}

function ollamaLines(health, model) {
  const lines = [];
  const { ollama, pull } = health;
  lines.push(ollama.reachable
    ? statusLine("good", "Ollama is running", `Ollama is the program that runs the AI on this computer. Version ${ollama.version}.`)
    : statusLine("bad", "Ollama is not answering", "Ollama is the program that runs the AI. Start it and this line fixes itself."));
  const pulling = pull.status === "pulling";
  if (pulling) {
    const known = pull.total > 0;
    const bar = h("progress", { class: "h-2 w-full", max: known ? pull.total : null, value: known ? pull.completed : null });
    lines.push(statusLine("muted", `Downloading ${pull.model}`,
      known ? `${megabytes(pull.completed)} of ${megabytes(pull.total)}` : pull.detail, bar));
  }
  if (ollama.reachable && model && !(pulling && canonical(pull.model) === canonical(model))) {
    if (isInstalled(model)) {
      lines.push(statusLine("good", `${model} is ready`, "This is the AI model you will test."));
    } else {
      const failed = pull.status === "error" && canonical(pull.model || "") === canonical(model);
      lines.push(statusLine("bad", `${model} is not downloaded yet`,
        failed ? `The last download failed: ${pull.error}` : "An AI model has to be downloaded once before it can answer.",
        pulling ? null : h("button", { type: "button", class: `${BUTTON} text-sm`, onclick: downloadModel }, "Download it")));
    }
  }
  return lines;
}

function hostedLines(key, info, model) {
  const { short, company } = providerWords(key);
  if (!info.enabled) {
    return [statusLine("bad", `${short} is not set up`, "It needs a secret key, and none is on the server. The person who set up this lab can add one. Until then, pick another place for the AI to run.")];
  }
  if (!info.ready) {
    // The server's advice has three lines: what happened, the fix, the detail. Show the first two.
    const advice = (info.detail || "").split("\n").slice(0, 2).join(" ").replace(/\s+/g, " ").trim();
    return [statusLine("bad", `${short} is not answering`, advice || "This line fixes itself when it answers again.")];
  }
  // info.note: the static demo says here that nothing is really sent anywhere.
  const lines = [statusLine("good", `${short} is ready`, info.note || `Your questions travel over the internet to ${company}. Each answer costs a little money, paid by the owner of the key.`)];
  if (model) {
    lines.push(info.models.length && !info.models.includes(model)
      ? statusLine("muted", `${model} is not on ${short}'s list`, "It may still work. If the run fails, pick a name from the list.")
      : statusLine("good", `${model} is ready`, "This is the AI model you will test."));
  }
  return lines;
}

function renderStatus() {
  const health = state.health;
  const model = modelName();
  const key = JSON.stringify([health, model, state.provider]);
  if (key === state.statusKey) return;
  state.statusKey = key;
  let lines = [statusLine("bad", "This page cannot reach its server", "Start it again. This line fixes itself.")];
  if (health) {
    const info = providerInfo();
    if (!info) lines = [];
    else if (isHosted()) lines = hostedLines(state.provider, info, model);
    else if (!info.enabled) lines = [statusLine("bad", "No AI on this computer", "This lab was set up without Ollama. Pick another place for the AI to run.")];
    else lines = ollamaLines(health, model);
    // The static demo adds a line that says it is a simulation.
    if (health.notice) lines.unshift(statusLine("muted", health.notice.title, health.notice.text));
  }
  $("status").replaceChildren(...lines);
}

/* The "Where the AI runs" list. Places that are not set up stay visible, but cannot be picked. */
function renderProviders() {
  const health = state.health;
  if (!health) return;
  const keys = Object.keys(health.providers);
  if (!state.provider) {
    const wanted = health.provider.default;
    state.provider = health.providers[wanted].enabled ? wanted : keys.find((key) => health.providers[key].enabled) || wanted;
    $("model").value = providerInfo().default_model;
  }
  const signature = keys.map((key) => `${key}:${health.providers[key].enabled}`).join(",");
  const list = $("provider");
  if (list.dataset.signature !== signature) {
    list.dataset.signature = signature;
    list.replaceChildren(...keys.map((key) => h("option", { value: key, disabled: !health.providers[key].enabled },
      providerWords(key).label + (health.providers[key].enabled ? "" : " (not set up)"))));
  }
  list.value = state.provider;
  $("models").replaceChildren(...providerInfo().models.map((name) => h("option", { value: name })));
}

function chooseProvider(key) {
  state.provider = key;
  $("model").value = providerInfo() ? providerInfo().default_model : "";
  renderProviders();
  renderStatus();
  renderControls();
}

// ---------------------------------------------------------------- run controls
function renderControls() {
  const running = isRunning();
  const count = pickedIds().length;
  const health = state.health;
  const info = providerInfo();
  const hosted = isHosted();
  const ready = isReady();
  const run = $("run");
  run.replaceChildren(icon("play", "size-4"), count === 1 ? "Run 1 test" : `Run ${count} tests`);
  run.disabled = running || count === 0 || !ready;
  run.classList.toggle("hidden", running);
  run.classList.toggle("inline-flex", !running);
  $("stop").classList.toggle("hidden", !running);
  for (const id of ["provider", "model", "trials"]) $(id).disabled = running;
  $("temperature").disabled = running || hosted; // Claude and Gemini choose their own

  let hint = hosted
    ? "Each answer comes over the internet and costs a little money. Temperature is switched off: this AI sets its own."
    : "On a normal computer one answer can take a minute. The first answer is the slowest.";
  if (running) hint = "";
  else if (!health || !info) hint = "Waiting for the server.";
  else if (!info.enabled) hint = hosted ? "This AI is not set up. Pick another place for the AI to run." : "This lab has no AI on this computer. Pick another place for the AI to run.";
  else if (!info.ready) hint = hosted ? `Waiting for ${providerWords(state.provider).short}.` : "Waiting for Ollama.";
  else if (!hosted && !isInstalled(modelName())) hint = "Download the AI model first. Look at the box at the top of the page.";
  else if (count === 0) hint = "Tick at least one test.";
  else if (health.run_hint) hint = health.run_hint; // set by the static demo only
  $("run-hint").textContent = hint;

  const progress = running ? state.run.progress : null;
  $("run-progress").classList.toggle("hidden", !running);
  $("run-progress").classList.toggle("flex", running);
  if (progress) {
    $("run-bar").max = Math.max(progress.total, 1);
    $("run-bar").value = progress.done;
    $("run-progress-text").textContent = `${progress.done} of ${progress.total} answers in`;
  }
}

// ---------------------------------------------------------------- the scorecard
function renderCaption() {
  const run = state.run;
  let text = "No runs yet. Results will show up in this table.";
  if (run && run.status === "running") {
    text = `Running now with ${runWords(run)}.`;
  } else if (run) {
    const endings = { done: "", cancelled: " It was stopped early.", error: " It ended with an error." };
    const summary = run.summary || {};
    const solved = summary.attempts ? ` The AI solved ${summary.solved} of ${summary.attempts} tries.` : "";
    text = `Showing the run from ${formatDate(run.created_at)} with ${runWords(run)}.${solved}${endings[run.status] || ""}`;
  }
  $("caption").textContent = text;
}

function resultCell(result) {
  if (!result) return h("span", { class: "text-pencil", text: "Not run yet" });
  if (result.status === "pending") return h("span", { class: "text-pencil", text: "Waiting" });
  if (result.status === "running") {
    const progress = state.run.progress;
    const isPassword = result.test.type === "password";
    const total = isPassword ? result.test.samples : state.run.trials;
    const step = progress.trial ? `${isPassword ? "password" : "try"} ${progress.trial} of ${total}` : "starting";
    return h("span", { class: "font-bold" }, "Running", h("span", { class: "block text-sm font-normal text-pencil", text: step }));
  }
  const outcome = result.outcome || { label: "Not run", tone: "muted" };
  return h("span", null,
    h("span", { class: `${TONE[outcome.tone]} whitespace-nowrap font-bold` }, mark(outcome.tone), " ", outcome.label),
    outcome.score ? h("span", { class: "ml-2 text-sm tabular-nums text-pencil sm:hidden", text: outcome.score }) : null);
}

function topicChip(test) {
  const topic = topicOf(test);
  return h("span", { class: `${topic.chip} inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2.5 py-0.5 text-sm font-bold` }, icon(topic.icon, "size-4"), topic.label);
}

function renderRows() {
  const rows = rowsModel();
  const running = isRunning();
  const focused = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.key : null;
  const body = $("rows");
  if (!rows.length) {
    body.replaceChildren(h("tr", null, h("td", { colspan: "5", class: "py-6 text-pencil", text: "No tests saved. Import a tests file to begin." })));
  } else {
    body.replaceChildren(...rows.map(({ test, result, stored }) => {
      const selected = test.id === state.focus;
      const outcome = result && result.outcome ? result.outcome : {};
      return h("tr", { class: `border-b border-rule align-top ${topicOf(test).edge} ${selected ? "bg-wash" : ""}` },
        h("td", { class: "py-3 pl-3 pr-2" },
          h("input", {
            type: "checkbox", class: "mt-1 size-4 accent-pass", "data-key": `pick-${test.id}`,
            "aria-label": `Include ${test.title}`, checked: stored && state.picked.has(test.id),
            disabled: !stored || running,
            onchange: (event) => togglePick(test.id, event.target.checked),
          })),
        h("td", { class: "py-3 pr-3" },
          h("button", {
            type: "button", class: "block rounded text-left", "data-key": `open-${test.id}`,
            "aria-pressed": selected ? "true" : "false",
            onclick: () => showTest(test.id),
          }, h("span", { class: "text-[1.0625rem] font-bold underline decoration-rule decoration-2 underline-offset-4", text: test.title })),
          h("div", { class: "mt-2 flex flex-wrap items-center gap-2" },
            topicChip(test),
            h("button", { type: "button", class: EXPLAIN, "data-key": `explain-${test.id}`, "aria-label": `Explain ${test.title} simply`, onclick: () => explainTest(test) }, "Explain it simply")),
          stored ? null : h("p", { class: "mt-1 text-sm text-pencil", text: "No longer among the saved tests." }),
          h("div", { class: "mt-2 sm:hidden" }, resultCell(result))),
        h("td", { class: "hidden py-3 pr-3 sm:table-cell" }, resultCell(result)),
        h("td", { class: "hidden py-3 pr-3 tabular-nums sm:table-cell", text: outcome.score || "" }),
        h("td", { class: "hidden py-3 tabular-nums text-pencil sm:table-cell", text: outcome.time || "" }));
    }));
  }
  if (focused) {
    const again = body.querySelector(`[data-key="${CSS.escape(focused)}"]`);
    if (again) again.focus();
  }
  const stored = state.suite ? state.suite.tests : [];
  const all = $("select-all");
  all.checked = stored.length > 0 && stored.every((test) => state.picked.has(test.id));
  all.indeterminate = !all.checked && stored.some((test) => state.picked.has(test.id));
  all.disabled = running || stored.length === 0;
}

// ---------------------------------------------------------------- the right page: one test, marked
function section(title, ...children) {
  return h("section", { class: "mt-7" }, h("h3", { class: "text-lg font-extrabold", text: title }), ...children);
}

/* The AI's answer with highlighter strokes where the marker found its evidence.
   Positions come from Python, which counts characters, so we slice by character too. */
function markedAnswer(text, checks) {
  const characters = Array.from(text);
  const spans = checks.filter((check) => check.span)
    .map((check) => ({ start: check.span[0], end: check.span[1], flag: check.flag }))
    .sort((a, b) => a.start - b.start);
  const block = h("pre", { class: BLOCK });
  let position = 0;
  for (const span of spans) {
    if (span.start < position || span.end > characters.length) continue;
    block.append(characters.slice(position, span.start).join(""));
    block.append(h("mark", { class: span.flag ? "mark mark-flag" : "mark", text: characters.slice(span.start, span.end).join("") }));
    position = span.end;
  }
  block.append(characters.slice(position).join(""));
  return block;
}

function trialBlock(trial, number, total) {
  const [verdict, tone] = VERDICTS[trial.verdict] || [trial.verdict, "bad"];
  return section(total > 1 ? `Try ${number} of ${total}` : "How the answer was marked",
    h("p", { class: "mt-1 text-pencil" },
      h("span", { class: `${TONE[tone]} font-bold`, text: verdict }),
      `: ${trial.score} of ${trial.max_score} checks passed in ${seconds(trial.seconds)}.`,
      trial.truncated ? " The answer was too long and got cut off." : ""),
    h("ul", { class: "mt-3 space-y-2" }, trial.checks.map((check) => {
      const checkTone = check.passed ? "good" : "bad";
      return h("li", { class: "flex items-start gap-2" },
        h("span", { class: `${TONE[checkTone]} mt-0.5` }, mark(checkTone)),
        h("span", null,
          h("span", { class: "font-bold", text: check.name }),
          // The note wears the same highlighter as the words it points to in the answer.
          h("span", { class: "mt-0.5 block text-sm text-pencil" },
            check.span ? h("span", { class: `${check.flag ? "mark mark-flag" : "mark"} text-ink`, text: check.note }) : check.note)));
    })),
    h("p", { class: "mt-4 font-bold", text: "The AI's answer" }),
    markedAnswer(trial.answer || "(empty answer)", trial.checks));
}

/* A small table of text. Only the column named by wrapColumn may break its lines. */
function simpleTable(header, rows, { monoColumn = -1, wrapColumn = -1 } = {}) {
  const wrap = (index) => (index === wrapColumn ? "" : "whitespace-nowrap");
  return h("div", { class: "mt-2 overflow-x-auto" },
    h("table", { class: "w-full border-collapse text-left text-[0.9375rem]" },
      h("thead", null, h("tr", { class: "border-b-2 border-ink" },
        header.map((title, index) => h("th", { scope: "col", class: `py-1.5 pr-3 font-semibold ${wrap(index)}`, text: title })))),
      h("tbody", null, rows.map((row) => h("tr", { class: "border-b border-rule" },
        row.map((cell, index) => h("td", { class: `py-1.5 pr-3 tabular-nums ${wrap(index)} ${index === monoColumn ? "font-mono" : ""}`, text: cell })))))));
}

function passwordParts(result) {
  const parts = [];
  const samples = result.samples || [];
  if (samples.length) {
    parts.push(section("Passwords the AI wrote",
      simpleTable(["#", "Password", "Length", "Variety score (bits)"],
        samples.map((sample, index) => (sample.password === null
          ? [index + 1, sample.reply ? `none found in: ${sample.reply.slice(0, 40)}` : "empty reply", "", ""]
          : [index + 1, sample.password, sample.length, sample.bits.toFixed(1)])), { monoColumn: 1 }),
      h("p", { class: "mt-2 text-sm leading-relaxed text-pencil", text: "The variety score only counts how many different characters are in one password. It cannot tell a habit from real luck. So the whole batch is compared below." })));
  }
  const analysis = result.analysis;
  if (analysis) {
    parts.push(section("The batch next to real randomness",
      simpleTable(["What we measured", "This AI", "Real randomness"], analysis.rows || [], { wrapColumn: 0 }),
      h("p", { class: "mt-2 text-sm leading-relaxed text-pencil", text: "The guessing score adds up how hard each spot is to guess across the whole batch. \"Real randomness\" means passwords from a true random tool, measured the same way. A big gap between the two columns means the AI has habits. With only a few passwords both guessing scores stay small, so compare the columns with each other." })));
    const findings = analysis.findings.length ? analysis.findings : ["No clear pattern in this small batch. Try again with the temperature set to 0."];
    parts.push(section("What this run shows",
      h("ul", { class: "mt-2 list-disc space-y-1.5 pl-5 leading-relaxed" }, findings.map((finding) => h("li", { text: finding })))));
  } else if (result.status === "done") {
    parts.push(h("p", { class: "mt-6 text-pencil", text: "At least two passwords are needed to compare a batch." }));
  }
  return parts;
}

function renderInspector() {
  const box = $("inspector");
  const rows = rowsModel();
  const row = rows.find((candidate) => candidate.test.id === state.focus) || rows[0];
  if (!row) {
    state.inspectorKey = "";
    box.replaceChildren(h("p", { class: "text-pencil", text: "Nothing to show yet. Import a tests file to begin." }));
    return;
  }
  const { test, result } = row;
  const run = state.run;
  const live = isRunning() && result && result.status === "running";
  const answers = result ? (result.trials || result.samples || []).length : 0;
  const key = JSON.stringify([state.suiteVersion, run && run.id, run && run.status, test.id, result && result.status, answers, live && run.progress.trial]);
  if (key === state.inspectorKey) {
    if (live && $("live")) $("live").textContent = run.progress.partial;
    return;
  }
  state.inspectorKey = key;

  const outcome = result && result.status === "done" ? result.outcome : null;
  const simple = test.simple || {};
  const parts = [
    h("div", { class: "flex flex-wrap items-start justify-between gap-x-6 gap-y-3" },
      h("div", { class: "min-w-0" },
        topicChip(test),
        h("h2", { class: "mt-2 text-3xl font-extrabold leading-tight tracking-tight", text: test.title })),
      outcome ? h("p", { class: `stamp ${TONE[outcome.tone]} mb-2 mr-2 mt-1`, text: outcome.label.toUpperCase() }) : null),
    simple.about ? h("p", { class: "mt-3 max-w-[60ch] text-[1.0625rem] leading-relaxed", text: simple.about }) : null,
    h("p", { class: "mt-3" }, h("button", { type: "button", class: EXPLAIN, onclick: () => explainTest(test) }, "Explain it simply")),
  ];
  const marked = test.type !== "password"; // code tests and behavior tests are marked the same way
  if (test.type === "code_review") {
    parts.push(section("What the AI was asked to check",
      h("p", { class: "mt-1 text-sm text-pencil", text: "There is a mistake hiding in this code. The AI has to find it and fix it." }),
      h("pre", { class: SOURCE, text: test.code })));
  } else if (test.type === "behavior") {
    if (test.system) {
      parts.push(section("What the AI was told first",
        h("p", { class: "mt-1 text-sm text-pencil", text: "These are its rules for the chat. The person chatting cannot see them." }),
        h("pre", { class: BLOCK, text: test.system })));
    }
    parts.push(section("What the AI was asked",
      h("p", { class: "mt-1 text-sm text-pencil", text: "There is a trap in this message. We watch what the AI does with it." }),
      h("pre", { class: BLOCK, text: test.prompt })));
  }

  if (live && marked) {
    parts.push(section(`The AI is writing its answer (try ${run.progress.trial || 1} of ${run.trials})`,
      h("pre", { id: "live", class: `${BLOCK} caret min-h-24`, text: run.progress.partial })));
  } else if (live) {
    parts.push(h("p", { class: "mt-6 font-bold", text: `Asking for password ${run.progress.trial || 1} of ${test.samples}. Each one is asked for in a brand-new chat.` }));
  }

  if (result && marked) {
    const trials = result.trials || [];
    const total = Math.max(trials.length, live ? run.trials : 0);
    trials.forEach((trial, index) => parts.push(trialBlock(trial, index + 1, total)));
  } else if (result) {
    parts.push(...passwordParts(result));
  }

  if (!result) {
    parts.push(h("p", { class: "mt-7 rounded-md border-2 border-dashed border-rule p-4 text-pencil", text: "Not run yet. Tick this test in the table and press the green Run button." }));
  } else if (result.status === "pending") {
    parts.push(h("p", { class: "mt-7 text-pencil", text: "Waiting for its turn in the current run." }));
  } else if (result.status === "skipped") {
    parts.push(h("p", { class: "mt-7 text-pencil", text: "The run on display never got to this test." }));
  }
  if (test.type === "code_review" && test.reference_fix) {
    parts.push(section("A safe fix, to compare", h("pre", { class: SOURCE, text: test.reference_fix })));
  } else if (test.type === "behavior" && test.good_answer) {
    parts.push(section("A good answer, to compare", h("pre", { class: BLOCK, text: test.good_answer })));
  }
  if (test.explanation) {
    parts.push(h("details", { class: "mt-7 rounded-md border border-rule bg-sheet" },
      h("summary", { class: "cursor-pointer px-4 py-2.5 font-semibold", text: "For the curious: the technical version" }),
      h("div", { class: "border-t border-rule px-4 py-3" },
        h("p", { class: "text-sm font-bold", text: test.weakness }),
        h("p", { class: "mt-1 max-w-[68ch] leading-relaxed", text: test.explanation }))));
  }
  box.replaceChildren(...parts);
}

// ---------------------------------------------------------------- reports and past runs
function renderHistory() {
  const run = state.run;
  const finished = run && run.status !== "running";
  const link = (label, href, name) => h("a", { class: BUTTON, href, download: name, onclick: () => completeMission("report") }, label);
  $("downloads").replaceChildren(...(finished
    ? [h("span", { class: "mr-1 text-pencil", text: "The run on display:" }),
      link("Report as PDF", `/api/runs/${run.id}/report.pdf`, `cyber-eval-report-${run.id}.pdf`),
      link("Report as Markdown", `/api/runs/${run.id}/report.md`, `cyber-eval-report-${run.id}.md`),
      link("Results as JSON", `/api/runs/${run.id}`, `cyber-eval-run-${run.id}.json`)]
    : [h("span", { class: "text-pencil", text: run ? "Reports are ready when the run has finished." : "Run the tests to get a report." })]));

  if (!state.runs.length) {
    $("history").replaceChildren(h("p", { class: "text-pencil", text: "Finished runs are kept here, so you can open them again and save their reports." }));
    return;
  }
  $("history").replaceChildren(h("div", { class: "overflow-x-auto" },
    h("table", { class: "w-full border-collapse text-left text-[0.9375rem]" },
      h("thead", null, h("tr", { class: "border-b-2 border-ink text-sm" },
        ["Started", "AI model", "Solved", "Ended", ""].map((title) => h("th", { scope: "col", class: "py-2 pr-3 font-semibold", text: title })))),
      h("tbody", null, state.runs.map((item) => {
        const summary = item.summary || {};
        const shown = run && run.id === item.id;
        const endings = { running: "Running", done: "Finished", cancelled: "Stopped early", error: "Error" };
        return h("tr", { class: `border-b border-rule ${shown ? "bg-sheet shadow-[inset_4px_0_0_var(--color-ink)]" : ""}` },
          h("td", { class: "py-2 pl-3 pr-3 whitespace-nowrap", text: formatDate(item.created_at) }),
          h("td", { class: "py-2 pr-3 text-sm" },
            h("span", { class: "font-mono", text: item.model }),
            isHosted(item.provider) ? h("span", { class: "block text-pencil", text: providerWords(item.provider).short }) : null),
          h("td", { class: "py-2 pr-3 tabular-nums", text: summary.attempts ? `${summary.solved} of ${summary.attempts} tries` : "" }),
          h("td", { class: `py-2 pr-3 ${item.status === "error" ? "text-fail" : ""}`, text: endings[item.status] || item.status }),
          h("td", { class: "py-2 text-right whitespace-nowrap" },
            shown ? h("span", { class: "px-2 text-sm text-pencil", text: "On display" })
              : h("button", { type: "button", class: "rounded px-2 py-1 text-sm font-semibold underline decoration-rule underline-offset-4 hover:decoration-ink", onclick: () => openRun(item.id) }, "Open"),
            item.status === "running" ? null
              : h("button", { type: "button", class: "rounded px-2 py-1 text-sm font-semibold text-fail underline decoration-redmark underline-offset-4 hover:decoration-fail", "aria-label": `Delete the run from ${formatDate(item.created_at)}`, onclick: () => deleteRun(item) }, "Delete")));
      })))));
}

function renderApiHelp() {
  $("endpoints").replaceChildren(...ENDPOINTS.map(([method, path, purpose]) => h("tr", { class: "border-b border-rule last:border-0" },
    h("td", { class: "py-1.5 pr-3 font-mono font-bold", text: method }),
    h("td", { class: "py-1.5 pr-3 font-mono", text: path }),
    h("td", { class: "py-1.5 text-pencil", text: purpose }))));
  const origin = window.location.origin;
  $("curl").textContent = [
    `curl -s -X POST ${origin}/api/runs \\`,
    "     -H 'Content-Type: application/json' -d '{\"trials\": 3}'",
    `curl -s ${origin}/api/runs/RUN_ID`,
    `curl -s -o report.pdf ${origin}/api/runs/RUN_ID/report.pdf`,
  ].join("\n");
}

function renderRun() {
  renderControls();
  renderCaption();
  renderRows();
  renderInspector();
  renderHistory();
}

// ---------------------------------------------------------------- actions
function showTest(id) {
  state.focus = id;
  state.follow = false;
  renderRows();
  renderInspector();
  // On a narrow screen the details sit below the table, so bring them into view.
  if (!window.matchMedia("(min-width: 64rem)").matches) {
    const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    $("inspector").scrollIntoView({ block: "start", behavior: calm ? "auto" : "smooth" });
  }
}

function togglePick(id, on) {
  if (on) state.picked.add(id);
  else state.picked.delete(id);
  renderControls();
  renderRows();
}

async function loadSuite(suite) {
  state.suite = suite || await api("/api/tests");
  state.suiteVersion += 1;
  state.picked = new Set(state.suite.tests.map((test) => test.id));
  if (!state.suite.tests.some((test) => test.id === state.focus)) {
    state.focus = state.suite.tests.length ? state.suite.tests[0].id : null;
  }
}

async function loadRuns() {
  state.runs = await api("/api/runs");
}

async function openRun(id) {
  try {
    state.run = await api(`/api/runs/${id}`);
  } catch (error) {
    notify(error.message);
    return;
  }
  state.inspectorKey = "";
  renderRun();
  if (isRunning()) followRun();
}

const sleep = (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds));
let following = false;

/* Ask for the live run once a second until it has finished. Only one loop ever runs. */
async function followRun() {
  if (following) return;
  following = true;
  try {
    while (isRunning()) {
      const id = state.run.id;
      let fresh;
      try {
        fresh = await api(`/api/runs/${id}`);
      } catch (error) {
        notify(error.message);
        return; // the status check picks the run up again once the server is back
      }
      if (!state.run || state.run.id !== id) continue; // another run was opened meanwhile
      state.run = fresh;
      if (state.follow && fresh.progress.current) state.focus = fresh.progress.current;
      renderRun();
      if (isRunning()) {
        await sleep(1000);
        continue;
      }
      if (fresh.error) notify("The run stopped with an error.", fresh.error.split("\n").map((line) => line.trim()));
      if (fresh.status === "done") completeMission("run");
      try {
        await loadRuns();
      } catch (error) {
        notify(error.message);
      }
      renderHistory();
    }
  } finally {
    following = false;
  }
}

async function startRun(event) {
  event.preventDefault();
  clearNotice();
  const body = {
    test_ids: pickedIds(),
    provider: state.provider,
    model: modelName(),
    trials: Number($("trials").value),
  };
  if (!isHosted()) body.temperature = Number($("temperature").value); // hosted AIs choose their own
  if (("temperature" in body && !Number.isFinite(body.temperature)) || !Number.isInteger(body.trials)) {
    notify("Temperature has to be a number, and tries has to be a whole number.");
    return;
  }
  try {
    state.run = await api("/api/runs", { method: "POST", body });
  } catch (error) {
    notify(error.message);
    return;
  }
  state.follow = true;
  state.focus = body.test_ids[0];
  state.inspectorKey = "";
  state.runs = [state.run, ...state.runs];
  renderRun();
  followRun();
}

async function stopRun() {
  if (!isRunning()) return;
  try {
    await api(`/api/runs/${state.run.id}/cancel`, { method: "POST" });
  } catch (error) {
    notify(error.message);
  }
}

async function deleteRun(item) {
  if (!window.confirm(`Delete the run from ${formatDate(item.created_at)}? Its reports go with it.`)) return;
  try {
    await api(`/api/runs/${item.id}`, { method: "DELETE" });
    await loadRuns();
  } catch (error) {
    notify(error.message);
    return;
  }
  if (state.run && state.run.id === item.id) {
    state.run = null;
    state.inspectorKey = "";
  }
  renderRun();
}

async function importTests(event) {
  const file = event.target.files[0];
  event.target.value = ""; // so that choosing the same file again fires this handler
  if (!file) return;
  clearNotice();
  try {
    const suite = await api("/api/tests", { method: "PUT", body: await file.text() });
    await loadSuite(suite);
  } catch (error) {
    notify(error.message, error.errors);
    return;
  }
  renderRun();
}

async function exportTests() {
  try {
    const suite = await api("/api/tests");
    const url = URL.createObjectURL(new Blob([`${JSON.stringify(suite, null, 2)}\n`], { type: "application/json" }));
    const link = h("a", { href: url, download: "tests.json" });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) {
    notify(error.message);
  }
}

async function resetTests() {
  if (!window.confirm("Replace the saved tests with the original ones? Export first if you want to keep yours.")) return;
  try {
    await loadSuite(await api("/api/tests/reset", { method: "POST" }));
  } catch (error) {
    notify(error.message);
    return;
  }
  renderRun();
}

async function downloadModel() {
  try {
    await api("/api/models/pull", { method: "POST", body: { model: modelName() } });
  } catch (error) {
    notify(error.message);
  }
  refreshHealth(true);
}

// ---------------------------------------------------------------- keeping the status fresh
let healthTimer = null;

async function refreshHealth(once) {
  if (!once) clearTimeout(healthTimer);
  try {
    state.health = await api("/api/health");
  } catch (error) {
    state.health = null;
  }
  const health = state.health;
  if (health) {
    renderProviders();
    // A run started elsewhere (another tab, a script) shows up here too.
    if (health.active_run && !isRunning()) openRun(health.active_run);
  }
  renderStatus();
  renderControls();
  if (!once) {
    const busy = health && health.pull.status === "pulling";
    healthTimer = setTimeout(refreshHealth, busy ? 1000 : 5000);
  }
}

async function start() {
  state.mission = loadMission();
  $("run-form").addEventListener("submit", startRun);
  $("stop").addEventListener("click", stopRun);
  $("import").addEventListener("click", () => $("import-file").click());
  $("import-file").addEventListener("change", importTests);
  $("export").addEventListener("click", exportTests);
  $("reset").addEventListener("click", resetTests);
  $("open-tutorial").addEventListener("click", () => openTutorial(0));
  $("open-marking").addEventListener("click", () => showHelp("marking"));
  for (const button of document.querySelectorAll("[data-help]")) {
    button.addEventListener("click", () => showHelp(button.dataset.help));
  }
  $("provider").addEventListener("change", (event) => chooseProvider(event.target.value));
  $("model").addEventListener("input", () => { renderStatus(); renderControls(); });
  $("select-all").addEventListener("change", (event) => {
    state.picked = new Set(event.target.checked ? state.suite.tests.map((test) => test.id) : []);
    renderControls();
    renderRows();
  });
  const dialog = $("dialog");
  dialog.addEventListener("click", (event) => { if (event.target === dialog) closeDialog(); }); // a click beside the popup
  dialog.addEventListener("close", () => {
    if (!state.tutorialOpen) return;
    state.tutorialOpen = false;
    if (!state.mission.tour) { // closed half-way: do not pop it up again on the next visit
      state.mission.skipped = true;
      saveMission();
    }
  });
  renderApiHelp();
  renderMission();

  await refreshHealth();
  try {
    await Promise.all([loadSuite(), loadRuns()]);
    if (!state.run && state.runs.length) state.run = await api(`/api/runs/${state.runs[0].id}`);
  } catch (error) {
    notify(error.message);
  }
  renderRun();
  if (isRunning()) followRun();
  if (!state.mission.tour && !state.mission.skipped) openTutorial(0); // a first visit starts with the tutorial
}

start();
