#!/usr/bin/env python3
"""Refresh the demo's copy of the page.

    python3 demo/build.py

The demo is a static copy of the real page (../web) plus sim.js, a pretend server that
runs in the browser. Run this after changing anything in ../web, so the demo shows the
same page. It copies the page's files into this folder and writes index.html with two
small changes: sim.js is loaded before the page's own script, and the note about the
API says that it is simulated here. It also packs the JSON files in data/ into data/bundle.js, the copy the page uses when
it is opened straight from the disk. Run it after changing a JSON file too.
Needs only Python 3.8 or newer.
"""
import json
import shutil
from pathlib import Path

DEMO = Path(__file__).resolve().parent
WEB = DEMO.parent / "web"
COPIES = ["app.js", "learn.js", "tailwind.css", "favicon.svg"]

APP_SCRIPT = '<script src="app.js" defer></script>'
DOCS_NOTE_START = "Everything this page does goes through a small web API"
DEMO_NOTE = ("In the real app, everything this page does goes through a small web API, so a script "
             "can do the same. In this demo a script in the page (sim.js) plays the server, so the "
             "commands below only work with the real app.</p>")


def main() -> None:
    for name in COPIES:
        shutil.copy2(WEB / name, DEMO / name)
    shutil.rmtree(DEMO / "fonts", ignore_errors=True)
    shutil.copytree(WEB / "fonts", DEMO / "fonts")

    page = (WEB / "index.html").read_text(encoding="utf-8")
    if page.count(APP_SCRIPT) != 1 or page.count(DOCS_NOTE_START) != 1:
        raise SystemExit("web/index.html has changed in a way this script does not know. Update demo/build.py.")
    page = page.replace(APP_SCRIPT, '<script src="data/bundle.js" defer></script>\n  <script src="sim.js" defer></script>\n  ' + APP_SCRIPT)
    start = page.index(DOCS_NOTE_START)
    end = page.index("</p>", start) + len("</p>")
    page = page[:start] + DEMO_NOTE + page[end:]
    page = page.replace("<title>", "<title>Demo: ", 1)
    (DEMO / "index.html").write_text(page, encoding="utf-8")

    # The same JSON files once more, packed into one script. The page reads this copy
    # when it is opened straight from the disk, where a browser will not fetch files.
    packed = {path.relative_to(DEMO / "data").as_posix(): json.loads(path.read_text(encoding="utf-8"))
              for path in sorted((DEMO / "data").rglob("*.json"))}
    for path in sorted((DEMO / "data" / "reports").glob("*.md")):  # the sample runs' Markdown reports, as text
        packed[path.relative_to(DEMO / "data").as_posix()] = path.read_text(encoding="utf-8")
    text = json.dumps(packed, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    (DEMO / "data" / "bundle.js").write_text(
        "/* Made by build.py from the JSON files in this folder. Do not edit: change the JSON, then run build.py. */\n"
        "window.CYBER_EVAL_DEMO_DATA = " + text + ";\n", encoding="utf-8")
    print("demo/ is up to date. Serve it with:  python3 -m http.server 8000 --directory demo")


if __name__ == "__main__":
    main()
