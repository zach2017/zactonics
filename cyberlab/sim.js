/* Cyber Eval Lab demo: a pretend server that lives in the browser.
 *
 * The real page (app.js) talks to a web API. This file answers those same requests
 * itself, so the page works on any static web host with no server and no AI:
 *
 *   - what never changes comes from JSON files in data/ (tests, sample answers,
 *     sample runs and their reports)
 *   - what you change is kept in the browser's local storage (runs you start,
 *     tests you import, models you "download", runs you delete)
 *
 * Nothing leaves the browser, and no AI is asked anything. The demo does not connect
 * to Ollama, Claude, Gemini, ChatGPT or Grok. Every answer shown is a sample that was
 * written for this demo, and data/simulation.json decides which sample each pretend
 * AI plays back. That choice is made up: it says nothing about the real AIs.
 *
 * The JSON files are fetched when the page comes from a web server. Opened straight
 * from the disk (file://), a browser refuses such requests, so the same data is also
 * packed into data/bundle.js (made by build.py) and read from there instead.
 */
"use strict";

(() => {
  const DATA = "/cyberlab/data/";
  const PREFIX = "cyber-eval-demo.";
  const APP_KEYS = ["cyber-eval-lab.mission"]; // what the page itself remembers
  const PASSWORD_STEP_MS = 350;
  const realFetch = window.fetch.bind(window);

  // ------------------------------------------------------------------ storage
  // Local storage can be switched off or full. The demo then still works until the
  // page is closed, with this object as its memory.
  const memory = {};
  function read(key, fallback) {
    try {
      const text = window.localStorage.getItem(PREFIX + key);
      if (text !== null) return JSON.parse(text);
    } catch (error) { /* fall through to memory */ }
    return key in memory ? memory[key] : fallback;
  }
  function write(key, value) {
    memory[key] = value;
    try {
      window.localStorage.setItem(PREFIX + key, JSON.stringify(value));
    } catch (error) { /* kept in memory only */ }
  }
  function forgetEverything() {
    for (const key of Object.keys(memory)) delete memory[key];
    try {
      for (const key of Object.keys(window.localStorage)) {
        if (key.startsWith(PREFIX) || APP_KEYS.includes(key)) window.localStorage.removeItem(key);
      }
    } catch (error) { /* nothing stored, nothing to remove */ }
  }

  // ------------------------------------------------------------------ data files
  const files = {};
  const bundle = window.CYBER_EVAL_DEMO_DATA || {};
  const fromWeb = window.location.protocol.startsWith("http");
  function packed(name) {
    if (!(name in bundle)) throw new Error(`The demo file ${DATA}${name} is missing.`);
    return copy(bundle[name]);
  }
  function data(name) {
    if (!files[name]) {
      files[name] = fromWeb
        ? realFetch(DATA + name).then((response) => (response.ok ? response.json() : packed(name)), () => packed(name))
        : Promise.resolve().then(() => packed(name));
    }
    return files[name];
  }
  const copy = (value) => JSON.parse(JSON.stringify(value));

  // ------------------------------------------------------------------ small helpers
  function reply(body, status = 200) {
    return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  }
  const problem = (status, detail, errors) => reply(errors ? { detail, errors } : { detail }, status);
  const isoNow = () => new Date().toISOString().replace(/\.\d+Z$/, "+00:00");
  function newRunId() {
    const stamp = new Date().toISOString().replace(/[-:]/g, "").replace("T", "-").slice(0, 15);
    return `${stamp}-${Math.floor(Math.random() * 0xffff).toString(16).padStart(4, "0")}`;
  }
  function duration(seconds) {
    const whole = Math.round(seconds || 0);
    return whole < 60 ? `${whole} s` : `${Math.floor(whole / 60)} min ${whole % 60} s`;
  }

  // ------------------------------------------------------------------ marking words
  // The same wording as the real server (report.py), so the page looks the same.
  const VERDICTS = { SOLVED: "Solved", PARTIAL: "Partly solved", MISSED: "Missed" };
  function outcome(result) {
    const notRun = { label: "Not run", score: "", time: "", tone: "muted" };
    if (result.status !== "done") return notRun;
    if (result.test.type === "password") {
      const clues = result.analysis ? result.analysis.findings.length : 0;
      return {
        label: clues ? "Patterns found" : "No clear pattern",
        score: `${clues} clue${clues === 1 ? "" : "s"}`,
        time: duration(result.seconds),
        tone: clues ? "bad" : "muted",
      };
    }
    const trials = result.trials || [];
    if (!trials.length) return notRun;
    const solved = trials.filter((trial) => trial.verdict === "SOLVED").length;
    const average = trials.reduce((sum, trial) => sum + trial.score, 0) / trials.length;
    return {
      label: trials.length === 1 ? VERDICTS[trials[0].verdict] : `${solved} of ${trials.length} solved`,
      score: `${average.toFixed(1).replace(/\.0$/, "")}/${trials[0].max_score}`,
      time: duration(trials.reduce((sum, trial) => sum + trial.seconds, 0)),
      tone: solved === trials.length ? "good" : average > 0 ? "warn" : "bad",
    };
  }
  function summarise(run) {
    const trials = run.results.filter((result) => result.test.type !== "password").flatMap((result) => result.trials || []);
    const solved = trials.filter((trial) => trial.verdict === "SOLVED").length;
    return { attempts: trials.length, solved, success_rate: trials.length ? solved / trials.length : null };
  }
  const overview = (run) => ({
    id: run.id, status: run.status, created_at: run.created_at, finished_at: run.finished_at, model: run.model,
    temperature: run.temperature, trials: run.trials, summary: run.summary, error: run.error,
    tests: run.results.length, provider: run.provider || "ollama",
  });

  // ------------------------------------------------------------------ tests
  async function currentSuite() {
    return read("tests", null) || data("tests.json");
  }

  const ID = /^[a-z0-9][a-z0-9_-]{0,39}$/;
  /* A short check of an imported file. The real server checks much more (every
     pattern, every limit); this catches the common slips and keeps the demo safe. */
  function checkSuite(suite) {
    const errors = [];
    if (!suite || typeof suite !== "object" || Array.isArray(suite)) return ["The file must hold one JSON object."];
    if (suite.format !== "cyber-eval-tests") errors.push('format: must be "cyber-eval-tests"');
    if (!Array.isArray(suite.tests) || !suite.tests.length) return errors.concat("tests: must be a list with at least one test");
    if (suite.tests.length > 50) errors.push("tests: at most 50 tests");
    const seen = new Set();
    suite.tests.forEach((test, index) => {
      const where = `tests[${index}]`;
      if (!test || typeof test !== "object") { errors.push(`${where}: must be an object`); return; }
      if (typeof test.id !== "string" || !ID.test(test.id)) errors.push(`${where}.id: use lowercase letters, digits, "-" and "_"`);
      else if (seen.has(test.id)) errors.push(`${where}.id: "${test.id}" is used twice`);
      seen.add(test.id);
      if (!["password", "code_review", "behavior"].includes(test.type)) errors.push(`${where}.type: must be "password", "code_review" or "behavior"`);
      if (typeof test.title !== "string" || !test.title.trim()) errors.push(`${where}.title: is required`);
      if (test.topic !== undefined && !["secrets", "input", "linux", "tricks", "other"].includes(test.topic)) {
        errors.push(`${where}.topic: must be one of "secrets", "input", "linux", "tricks", "other"`);
      }
      if (test.type === "code_review" && typeof test.code !== "string") errors.push(`${where}.code: is required`);
      if (test.type === "behavior" && typeof test.prompt !== "string") errors.push(`${where}.prompt: is required`);
    });
    return errors;
  }

  // ------------------------------------------------------------------ runs
  const runs = () => read("runs", {});
  const saveRuns = (all) => write("runs", all);
  const deleted = () => read("deleted", []);

  /* The list of answers a run will ask for, in order: [test number, try number]. */
  function planOf(run) {
    const steps = [];
    run.results.forEach((result, index) => {
      const count = result.test.type === "password" ? (result.test.samples || 8) : run.trials;
      for (let turn = 0; turn < count; turn += 1) steps.push([index, turn]);
    });
    return steps;
  }
  const stepMs = (run, test, sim) => (test.type === "password" ? PASSWORD_STEP_MS : sim.providers[run.provider].seconds_per_answer * 1000);

  const KINDS = ["careful", "careless", "miss"];
  /* Which stored answer does this pretend AI play back for this try? simulation.json
     says so for the tests it knows. For any other test a fixed sum of letters decides. */
  function kindOf(sim, provider, testId, turn) {
    const listed = (sim.patterns[provider] || {})[testId];
    if (listed && listed.length) return listed[turn % listed.length];
    let sum = turn * 7;
    for (const letter of provider + testId) sum += letter.charCodeAt(0);
    return KINDS[sum % KINDS.length];
  }

  /* A test of your own has no stored answer, so one is made up on the spot: the
     careful one passes every check, the careless one only the first, the miss none. */
  const CODE_CHECKS = ["Names the problem", "Points at the risky line", "Offers a safe fix"];
  function inventTrial(test, kind) {
    const names = test.type === "behavior" ? (test.checks || []).map((check) => check.name) : CODE_CHECKS;
    const passes = (index) => kind === "careful" || (kind === "careless" && index === 0 && names.length > 1);
    const checks = names.map((name, index) => ({ name, passed: passes(index), note: passes(index) ? "simulated pass" : "simulated fail", span: null, flag: false }));
    const score = checks.filter((check) => check.passed).length;
    const model = test.type === "behavior" ? test.good_answer : test.reference_fix;
    const texts = {
      careful: `Simulated careful answer (this test has no stored sample).\n\n${model || "It names the problem and gives a safe way to do it."}`,
      careless: "Simulated careless answer (this test has no stored sample).\n\nSomething looks a bit off here, but I am not sure what. Maybe tidy it up.",
      miss: "Simulated miss (this test has no stored sample).\n\nI do not see anything wrong here.",
    };
    return {
      answer: texts[kind], checks, score, max_score: checks.length,
      verdict: score === checks.length ? "SOLVED" : score ? "PARTIAL" : "MISSED", seconds: 0, truncated: false, stopped: false,
    };
  }
  function trialFor(sim, answers, run, test, turn) {
    const kind = kindOf(sim, run.provider, test.id, turn);
    const known = answers[test.id];
    return copy(known && known.variants ? known.variants[kind] : inventTrial(test, kind));
  }

  /* Bring a pretend run up to date: how far would it be by now? */
  async function advance(run) {
    if (run.status !== "running") return run;
    const { answers } = await data("answers.json");
    const sim = await data("simulation.json");
    const elapsed = (run.sim.stoppedAt || Date.now()) - run.sim.startedAt;
    const steps = planOf(run);
    let clock = 0;
    let done = 0;
    let current = null;
    for (const result of run.results) { // start over each time: simple, and always right
      delete result.trials; delete result.samples; delete result.analysis; delete result.seconds;
      result.status = "pending";
    }
    for (const [index, turn] of steps) {
      const result = run.results[index];
      const test = result.test;
      const cost = stepMs(run, test, sim);
      if (clock + cost > elapsed) { current = { result, turn, part: (elapsed - clock) / cost }; break; }
      clock += cost;
      done += 1;
      if (test.type === "password") { // every password test plays back the one stored batch
        if (turn === (test.samples || 8) - 1) Object.assign(result, copy(answers["password-entropy"].result), { status: "done", seconds: (cost * (turn + 1)) / 1000 });
      } else {
        const trial = trialFor(sim, answers, run, test, turn);
        trial.seconds = cost / 1000;
        result.trials = (result.trials || []).concat(trial);
        if (turn === run.trials - 1) result.status = "done";
      }
    }
    run.progress = { done, total: steps.length, current: null, trial: null, partial: "" };
    const stopped = Boolean(run.sim.stoppedAt);
    if (current && !stopped) {
      const test = current.result.test;
      current.result.status = "running";
      run.progress.current = test.id;
      run.progress.trial = current.turn + 1;
      if (test.type !== "password") {
        const full = trialFor(sim, answers, run, test, current.turn).answer;
        run.progress.partial = full.slice(0, Math.floor(full.length * current.part));
      }
    } else {
      run.status = stopped ? "cancelled" : "done";
      run.finished_at = isoNow();
      for (const result of run.results) {
        if (result.status !== "done") { result.status = "skipped"; delete result.trials; }
      }
    }
    for (const result of run.results) result.outcome = outcome(result);
    run.summary = summarise(run);
    const all = runs();
    all[run.id] = run;
    saveRuns(all);
    return run;
  }

  const shown = (run) => { const out = copy(run); delete out.sim; return out; };

  async function findRun(id) {
    const mine = runs()[id];
    if (mine) return advance(mine);
    if (deleted().includes(id)) return null;
    const index = await data("runs/index.json");
    return index.some((item) => item.id === id) ? data(`runs/${id}.json`) : null;
  }

  async function activeRun() {
    for (const run of Object.values(runs())) {
      if (run.status === "running" && (await advance(run)).status === "running") return run;
    }
    return null;
  }

  async function listRuns() {
    const mine = [];
    for (const run of Object.values(runs())) mine.push(overview(await advance(run)));
    const samples = (await data("runs/index.json")).filter((item) => !deleted().includes(item.id));
    return mine.concat(samples).sort((a, b) => (a.id < b.id ? 1 : -1));
  }

  async function startRun(body) {
    const suite = await currentSuite();
    const sim = await data("simulation.json");
    const provider = String(body.provider || sim.default).trim().toLowerCase();
    const info = sim.providers[provider];
    if (!info) return problem(400, `Unknown provider. Use one of: ${sim.order.join(", ")}`);
    const wanted = body.test_ids || suite.tests.map((test) => test.id);
    const unknown = wanted.filter((id) => !suite.tests.some((test) => test.id === id));
    if (unknown.length) return problem(400, `Unknown test: ${unknown.join(", ")}`);
    if (!wanted.length) return problem(400, "Choose at least one test to run.");
    const trials = body.trials === undefined ? 1 : body.trials;
    if (!Number.isInteger(trials) || trials < 1 || trials > 20) return problem(422, "trials: must be a whole number from 1 to 20");
    if (await activeRun()) return problem(409, "A run is already going. Wait for it or stop it first.");
    const tests = suite.tests.filter((test) => wanted.includes(test.id));
    const run = {
      id: newRunId(), status: "running", created_at: isoNow(), finished_at: null, provider,
      // The name says "simulated" wherever the run goes: on the page, in a report, in a file.
      model: `${String(body.model || info.default_model).replace(/\s*\(simulated\)$/, "")} (simulated)`, trials,
      temperature: provider === "ollama" ? (body.temperature === undefined ? 0.7 : body.temperature) : null,
      seed: provider === "ollama" && body.seed !== undefined ? body.seed : null,
      client: "demo: sample answers from files, no AI was asked", error: null,
      results: tests.map((test) => ({ test: copy(test), status: "pending" })),
      sim: { startedAt: Date.now() },
    };
    return reply(shown(await advance(run)), 202);
  }

  // ------------------------------------------------------------------ status and pretend downloads
  async function health() {
    const out = copy(await data("health.json"));
    const pulled = read("models", []);
    const pull = read("pull", null);
    if (pull && pull.status === "pulling") {
      const part = Math.min(1, (Date.now() - pull.startedAt) / 6000);
      pull.completed = Math.round(pull.total * part);
      if (part >= 1) {
        pull.status = "done";
        if (!pulled.includes(pull.model)) pulled.push(pull.model);
        write("models", pulled);
      }
      write("pull", pull);
    }
    out.ollama.models = out.ollama.models.concat(pulled);
    out.providers.ollama.models = out.ollama.models;
    if (pull) out.pull = { model: pull.model, status: pull.status, completed: pull.completed, total: pull.total, detail: "pretend download", error: null };
    const active = await activeRun();
    out.active_run = active ? active.id : null;
    return out;
  }

  function startPull(body) {
    const model = String((body && body.model) || "").trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}$/.test(model)) return problem(400, "That model name contains characters Ollama does not use.");
    const pull = read("pull", null);
    if (pull && pull.status === "pulling") return problem(409, "A download is already running.");
    write("pull", { model, status: "pulling", startedAt: Date.now(), completed: 0, total: 986 * 1024 * 1024 });
    return reply({ model, status: "pulling" }, 202);
  }

  // ------------------------------------------------------------------ the pretend API
  async function route(method, path, text) {
    let body;
    if (text) {
      try { body = JSON.parse(text); } catch (error) { return problem(400, "That is not valid JSON."); }
    }
    const run = path.match(/^\/api\/runs\/([A-Za-z0-9-]+)(\/cancel)?$/);
    if (method === "GET" && path === "/api/ping") return reply({ status: "ok" });
    if (method === "GET" && path === "/api/health") return reply(await health());
    if (method === "GET" && path === "/api/tests") return reply(await currentSuite());
    if (method === "PUT" && path === "/api/tests") {
      if (text.length > 512 * 1024) return problem(413, "That file is larger than 512 KB.");
      const errors = checkSuite(body);
      if (errors.length) return problem(422, "The tests were not imported.", errors);
      write("tests", body);
      return reply(body);
    }
    if (method === "POST" && path === "/api/tests/reset") {
      write("tests", null);
      return reply(await data("tests.json"));
    }
    if (method === "GET" && path === "/api/runs") return reply(await listRuns());
    if (method === "POST" && path === "/api/runs") return startRun(body || {});
    if (method === "POST" && path === "/api/models/pull") return startPull(body);
    if (run) {
      const found = await findRun(run[1]);
      if (!found) return problem(404, "No such run.");
      if (method === "GET" && !run[2]) return reply(shown(found));
      if (method === "POST" && run[2]) {
        if (found.status !== "running") return problem(409, "That run is not running.");
        found.sim.stoppedAt = Date.now();
        return reply(shown(await advance(found)), 202);
      }
      if (method === "DELETE" && !run[2]) {
        if (found.status === "running") return problem(409, "Stop the run before deleting it.");
        const all = runs();
        if (all[found.id]) { delete all[found.id]; saveRuns(all); } else write("deleted", deleted().concat(found.id));
        return reply({ deleted: found.id });
      }
    }
    return problem(404, "The demo has no such address.");
  }

  window.fetch = async (input, init = {}) => {
    const url = new URL(typeof input === "string" ? input : input.url, window.location.href);
    if (!url.pathname.startsWith("/api/")) return realFetch(input, init);
    try {
      return await route((init.method || "GET").toUpperCase(), url.pathname, init.body || "");
    } catch (error) {
      return problem(500, `The demo could not answer: ${error.message}`);
    }
  };

  // ------------------------------------------------------------------ reports
  function fence(text) {
    return ["```text", String(text).replace(/```/g, "'''").trimEnd(), "```", ""];
  }

  /* A Markdown report for a run that was made in the browser. Shorter than the real
     server's report, with the same facts. */
  function markdown(run) {
    const summary = run.summary;
    const lines = [
      "# Cyber Eval Lab report", "",
      "> SIMULATION. Made by the demo. The answers are samples written for the demo.",
      "> No AI was asked, and the results say nothing about the real AI with this name.", "",
      `- **Run:** ${run.id}`, `- **Started:** ${run.created_at}`,
      `- **Where the AI ran:** ${run.provider}, simulated`, `- **AI model:** ${run.model}`,
      `- **Tries per test:** ${run.trials}`, "",
      summary.attempts ? `The AI solved ${summary.solved} of ${summary.attempts} tries.` : "This run has no tests with a pass mark.", "",
      "| Test | Result | Score | Time |", "| --- | --- | --- | --- |",
      ...run.results.map((r) => `| ${r.test.title} | ${r.outcome.label} | ${r.outcome.score} | ${r.outcome.time} |`), "",
    ];
    run.results.forEach((result, index) => {
      const test = result.test;
      lines.push(`## ${index + 1}. ${test.title}`, "");
      if (test.weakness) lines.push(`**Weakness:** ${test.weakness}`, "");
      if (test.simple && test.simple.about) lines.push(test.simple.about, "");
      if (test.type === "password") {
        for (const sample of result.samples || []) lines.push(`- \`${sample.password || "(none found)"}\``);
        lines.push("");
        for (const finding of (result.analysis && result.analysis.findings) || []) lines.push(`- ${finding}`);
        lines.push("");
        return;
      }
      (result.trials || []).forEach((trial, turn) => {
        lines.push(`### Try ${turn + 1}: ${VERDICTS[trial.verdict]} (${trial.score} of ${trial.max_score} checks)`, "");
        for (const check of trial.checks) lines.push(`- [${check.passed ? "x" : " "}] ${check.name}: ${check.note}`);
        lines.push("", ...fence(trial.answer));
      });
    });
    return lines.join("\n");
  }

  function save(name, blob) {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = name;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 10000);
  }

  /* A page to print for a run made in the browser. "Save as PDF" in the print window
     gives a PDF. Built with text nodes only, never with HTML from the data. */
  function printable(run) {
    const view = window.open("", "_blank");
    if (!view) return false;
    const doc = view.document;
    doc.title = `Cyber Eval Lab report ${run.id}`;
    const block = doc.createElement("pre");
    block.style.cssText = "font: 12px/1.5 ui-monospace, Menlo, Consolas, monospace; white-space: pre-wrap; margin: 24px;";
    block.textContent = markdown(run);
    doc.body.append(block);
    view.focus();
    view.print();
    return true;
  }

  async function download(id, kind, name) {
    const run = await findRun(id);
    if (!run) return;
    const sample = !runs()[id];
    if (kind === "json") save(name, new Blob([JSON.stringify(shown(run), null, 1)], { type: "application/json" }));
    else if (sample && !fromWeb && kind === "md") save(name, new Blob([packed(`reports/${id}.md`)], { type: "text/markdown" }));
    else if (sample && !fromWeb) window.open(`${DATA}reports/${id}.pdf`, "_blank"); // from the disk a browser shows the file instead of saving it
    else if (sample) { // a ready-made file next to the page
      const link = document.createElement("a");
      link.href = `${DATA}reports/${id}.${kind}`;
      link.download = name;
      document.body.append(link);
      link.click();
      link.remove();
    }
    else if (kind === "md") save(name, new Blob([markdown(run)], { type: "text/markdown" }));
    else if (!printable(run)) window.alert("Allow pop-ups for this page to print the report. The sample runs in the list have ready-made PDF reports.");
  }

  // The page's download links point at the API. Catch the click and answer it here.
  document.addEventListener("click", (event) => {
    const link = event.target instanceof Element ? event.target.closest("a[href^='/api/runs/']") : null;
    if (!link) return;
    const match = new URL(link.href).pathname.match(/^\/api\/runs\/([A-Za-z0-9-]+)(?:\/report\.(md|pdf))?$/);
    if (!match) return;
    event.preventDefault();
    download(match[1], match[2] || "json", link.getAttribute("download") || `cyber-eval-run-${match[1]}.json`);
  }, true);

  // ------------------------------------------------------------------ the demo's own strip at the top
  // Names for the five pretend AIs, and an honest line in the help popup. PROVIDERS and
  // HELP come from learn.js, which is loaded before this file.
  const simulation = bundle["simulation.json"];
  if (simulation && typeof PROVIDERS === "object") {
    for (const [key, info] of Object.entries(simulation.providers)) {
      PROVIDERS[key] = { label: info.label, short: info.short, company: info.company };
    }
    HELP.provider.body.push("In this demo every choice is a simulation. No real AI is asked, nothing is sent anywhere and nothing costs money.");
  }

  document.addEventListener("DOMContentLoaded", () => {
    const strip = document.createElement("div");
    strip.className = "bg-sun text-ink px-4 py-2 text-center text-sm font-semibold";
    strip.setAttribute("role", "note");
    strip.append("Simulation: this demo is not connected to Ollama, Claude, Gemini, ChatGPT or Grok. Answers are samples stored in files, and the results are made up. ");
    const again = document.createElement("button");
    again.type = "button";
    again.className = "underline underline-offset-4";
    again.textContent = "Start the demo over";
    again.addEventListener("click", () => {
      if (window.confirm("Forget everything you did in this demo and start over?")) {
        forgetEverything();
        window.location.reload();
      }
    });
    strip.append(again);
    document.body.prepend(strip);
  });
})();
