# The static demo (a simulation)

This folder is the whole lab as a plain website: the same page, the same tutorial, the
same popups. **It is a simulation.** It does not connect to Ollama, Claude, Gemini,
ChatGPT or Grok, and it calls no API at all. A script in the page (`sim.js`) plays the
server:

- What never changes is read from JSON files in `data/`.
- What you do is kept in your browser's local storage: runs you start, tests you
  import, models you "download", runs you delete. **Start the demo over** in the yellow
  strip at the top forgets all of it.

The model names in the lists are real. Everything else is made up: every answer is a
**sample written for this demo**, and which sample a pretend AI plays back was drawn at
random and stored in `data/simulation.json`. Each pretend AI passes some tests and
fails others. **That says nothing about how the real AIs would do.** The page, the
status box, every run and every report say "simulated".

## Open it

Either way works:

- Double-click `index.html`. (From the disk the page reads `data/bundle.js`, a packed
  copy of the JSON files, because a browser will not fetch files from the disk.)
- Or serve the folder, which reads the JSON files themselves: `make demo` from the
  project folder, or `python3 -m http.server 8000 --directory demo`, then open
  <http://localhost:8000>.

To put it online, upload this folder as it is to any static host (GitHub Pages, Azure
Static Web Apps, a bucket). It works from a subfolder too, and loads nothing from
other websites.

## What you can try

- The tutorial (it opens on the first visit) and the four-step mission.
- **Where the AI runs**: Ollama, Claude, Gemini, ChatGPT and Grok, each with a list of
  model names to pick from. All five are simulated.
- Set up a run: tick tests, pick the tries, press **Run**. Watch an answer appear,
  stop a run, open a test, read **Explain it simply**, look at the checks.
- Past runs: one sample run per pretend AI is there from the start, with PDF and
  Markdown reports.
- Tests: import `data/more-tests.json` (17 tests) or a file of your own, export,
  restore. A test of your own has no stored answer, so the demo makes one up and
  labels it "Simulated".
- Download reports, delete runs, "download" another Ollama model.

## What is different from the real app

| In the demo | In the real app |
| --- | --- |
| Five pretend AIs; no API is called | Ollama, Claude and Gemini, for real |
| Answers are stored samples; pass or fail follows `data/simulation.json` | A real AI answers and is marked |
| A test of your own gets a made-up answer and made-up marks | It is really marked with its patterns |
| An imported file gets a short check | Every rule is checked |
| The Markdown report of a run you start is shorter; "PDF" opens a page to print | Full reports |
| Temperature and model name change nothing | They change the answers |
| The API commands under "For coders" do not work | They do |

## The files

| File | What it holds |
| --- | --- |
| `index.html`, `app.js`, `learn.js`, `tailwind.css`, `fonts/` | A copy of the real page from `../web` |
| `sim.js` | The pretend server and the yellow strip |
| `data/simulation.json` | The five pretend AIs: names, model lists, pretend speed, and for each test which stored answer each try plays back |
| `data/health.json` | What the status box shows |
| `data/tests.json`, `data/more-tests.json` | The ten built-in tests, and the 17-test example file |
| `data/answers.json` | For each test: a careful answer, a careless one and a plain miss, already marked |
| `data/runs/`, `data/reports/` | Five sample runs and their reports |
| `data/bundle.js` | All of the JSON above packed into one script, for opening from the disk |
| `build.py` | Copies the page from `../web` and packs `bundle.js` again |

**Changing the simulation.** Edit `data/simulation.json`: add a model name to a list,
or change a test's line under `patterns` to any mix of `"careful"`, `"careless"` and
`"miss"`. Then run `make demo-build` (or `python3 demo/build.py`) so that `bundle.js`
matches, and press **Start the demo over** on the page. Run the same command after
changing anything in `../web`.
