#!/usr/bin/env python3
"""The enrolment pages: branding by the operator, the copy button, and the policy that keeps every other script out."""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

from helper import GATEWAY, Checks

sys.dont_write_bytecode = True
sys.path.insert(0, GATEWAY)
import pages  # noqa: E402

ok = Checks()
STRICT = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
COLOURS = {"background": "#ffffff", "text": "#000000", "accent": "#0b57d0", "accent_text": "#ffffff",
           "background_dark": "#000000", "text_dark": "#ffffff", "accent_dark": "#0b57d0", "accent_dark_text": "#ffffff"}
GOOD = {"name": "Übung & Co", **COLOURS, "contact": {"en": "Ask <Eve>.", "de": "Frag <Eve>."}}
SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">%s</svg>'
PATH = '<path fill="currentColor" d="M0 0L9.5 9e0z"/>'
T = tempfile.mkdtemp()


def load(brand=None, logo=None):
    """The brand from a fresh directory, and what was wrong with it."""
    d = tempfile.mkdtemp(dir=T)
    for name, content in (("branding.json", brand), ("logo.svg", logo)):
        if content is not None:
            with open(f"{d}/{name}", "wb") as f:
                f.write(content if isinstance(content, bytes) else (content if isinstance(content, str) else json.dumps(content)).encode())
    return pages.load_brand(d)


def neutral(what, *files):
    brand, problem = load(*files)
    ok(f"refused, page stays neutral: {what}", problem and brand == pages.load_brand(T + "/missing")[0])


def text(page):
    return page[1]


try:
    brand, problem = pages.load_brand(T + "/missing")
    ok("no directory: neutral, and not a problem", problem is None and "<title>" in text(pages.message(brand, "en", "nothing")) and "Relay</title>" in text(pages.message(brand, "en", "nothing")))
    ours, problem = load(GOOD, SVG % PATH)
    page = text(pages.message(ours, "en", "external"))
    ok("name, colours and contact are used, masked", problem is None and "Übung &amp; Co</title>" in page and "#0b57d0" in page and "Ask &lt;Eve&gt;." in page and "<Eve>" not in page)
    ok("logo stands in the page itself, nothing is loaded", '<svg' in page and 'd="M0 0L9.5 9e0z"' in page and not re.search(r"<img|src=|url\(|@import|@font-face", page))
    ok("logo has a name for screen readers", 'role="img"' in page and 'aria-label="Übung &amp; Co"' in page)
    ok("100% in the name does not break the page", "100% %s" in text(pages.message(load({**GOOD, "name": "100% %s"})[0], "de", "nothing")))
    ok("logo colour may be left out, then as the text", ours["logo_color"] == "#000000" and load({**GOOD, "logo_color": "#0b57d0"})[0]["logo_color"] == "#0b57d0")
    ok("logo alone is enough", load(None, SVG % PATH)[1] is None and "<svg" in text(pages.message(load(None, SVG % PATH)[0], "en", "nothing")))

    for what, value in [("empty name", {"name": ""}), ("name of 41 characters", {"name": "x" * 41}), ("control character", {"name": "a\x00b"}),
                        ("reversed writing", {"name": "a\u202eb"}), ("name is a number", {"name": 5}), ("style in a colour", {"accent": "</style>"}),
                        ("colour with a line end", {"accent": "#0b57d0\n"}), ("text like the background", {"text": "#fefefe"}),
                        ("dark button nobody can read", {"accent_dark_text": "#0050e0"}), ("logo colour like the background", {"logo_color": "#eeeeee"}), ("misspelt key", {"acent": "#0b57d0"}),
                        ("contact too long", {"contact": {"en": "x" * 201}}), ("contact in an unknown language", {"contact": {"fr": "x"}}), ("contact is nothing", {"contact": None})]:
        neutral(what, {**GOOD, **value})
    neutral("only some colours", {"accent": "#0b57d0", "accent_text": "#ffffff"})
    for what, raw in [("list", "[]"), ("broken JSON", "{"), ("not UTF-8", b"\xff\xfe"), ("nested 5000 deep", "[" * 5000), ("too large", " " * 20000 + "{}")]:
        neutral(what, raw)

    for what, inner in [("script", "<script>x</script>"), ("style", "<style>*{}</style>"), ("event", '<path d="M0 0" onclick="x"/>'), ("link", '<a href="x"/>'),
                        ("reference", '<use href="#x"/>'), ("image", '<image href="https://evil.example"/>'), ("foreign content", "<foreignObject/>"),
                        ("text", "<text>x</text>"), ("loose text", "x"), ("fill with url", '<path fill="url(https://evil.example)" d="M0 0"/>'),
                        ("style attribute", '<path style="fill:red" d="M0 0"/>'), ("quote in a path", '<path d="M0 0&quot;&gt;"/>'), ("animation", '<animate attributeName="d"/>'),
                        ("other namespace", '<path xmlns="http://www.w3.org/1999/xhtml" d="M0 0"/>'), ("nested 2000 deep", "<g>" * 2000 + "</g>" * 2000)]:
        neutral("logo with " + what, GOOD, SVG % inner)
    for what, logo in [("entities", '<!DOCTYPE svg [<!ENTITY a "aaaa">]>' + SVG % PATH), ("no viewBox", (SVG % PATH).replace("viewBox", "id")), ("PNG", b"\x89PNG\r\n\x1a\n"),
                       ("UTF-16", ('<?xml version="1.0" encoding="UTF-16"?>' + SVG % PATH).encode("utf-16")), ("too large", SVG % (PATH + " " * 20480)), ("HTML", "<html/>"), ("broken XML", (SVG % PATH)[:-6])]:
        neutral("logo: " + what, GOOD, logo)

    def check(d):
        """`pages.py DIRECTORY`, as install.sh --check calls it: (exit code, words). A minute of thinking is a failure."""
        try:
            result = subprocess.run([sys.executable, "-I", GATEWAY + "/pages.py", d], capture_output=True, text=True, timeout=5)
            return result.returncode, result.stdout
        except subprocess.TimeoutExpired:
            return None, "hangs"

    many = "24 " * 2000 + "24-5"   # wrong only at the very end: must not be tried in every possible way
    for what, inner in (("points", f'<polygon points="{many}"/>'), ("transform", f'<g transform="matrix({many})"/>'), ("viewBox", None)):
        d = tempfile.mkdtemp(dir=T)
        with open(d + "/logo.svg", "w", encoding="utf-8") as f:
            f.write(SVG % inner if inner else (SVG % PATH).replace("0 0 10 10", many))
        code, said = check(d)
        ok(f"long row of numbers with a mistake at the end, {what}: refused at once", code == 1 and f"attribute {what}" in said)
    ok("long row of numbers without a mistake is accepted", load(None, SVG % f'<polygon points="{"24 1.5,-.5e1 " * 1000}"/>')[1] is None)

    d = tempfile.mkdtemp(dir=T)
    with open(d + "/branding.json", "w", encoding="utf-8") as f:
        json.dump(GOOD, f)
    for mode, file_mode, good in ((0o755, 0o644, True), (0o711, 0o644, True), (0o744, 0o644, False), (0o755, 0o600, False)):
        os.chmod(d + "/branding.json", file_mode)
        os.chmod(d, mode)
        code, said = check(d)
        ok(f"--check: directory {mode:o}, file {file_mode:o}: {'accepted' if good else 'the service cannot read it'}", (code, "accepted" in said, "for the service" in said) == (int(not good), good, not good))
    if os.geteuid():   # root may enter anything
        os.chmod(d, 0o600)
        ok("the service cannot enter the directory: neutral, and it says so", pages.load_brand(d)[1] and pages.load_brand(d)[0]["name"] == "Relay")
        os.chmod(d, 0o755)
    d = tempfile.mkdtemp(dir=T)
    os.symlink(d + "/gone", d + "/logo.svg")
    ok("link to a file that is gone: neutral, and it says so", pages.load_brand(d)[1])
    d = tempfile.mkdtemp(dir=T)
    os.mkdir(d + "/branding.json")
    ok("refused, page stays neutral: a directory instead of the file", pages.load_brand(d)[1] and pages.load_brand(d)[0]["name"] == "Relay")
    for accept, wanted in [("de-AT,de;q=0.9,en;q=0.8", "de"), ("fr,en;q=0.9,de;q=0.1", "en"), ("fr", "en"), ("", "en"), (None, "en"), ("den,x-de", "en")]:
        ok(f"language for {accept!r}: {wanted}", pages.language(accept) == wanted)
    ok("every text in both languages", all(set(t) == {"en", "de"} for _, t in pages.TEXTS.values()) and set(pages.WORDS["en"]) == set(pages.WORDS["de"]))
    for lang, minutes in (("en", "ten minutes"), ("de", "zehn Minuten")):
        with open(GATEWAY + "/enroll.py", encoding="utf-8") as f:
            ok(f"{lang}: ten minutes are what the service allows", minutes in pages.WORDS[lang]["short"] and re.search(r"REQUEST_S\b.* = 600,", f.read()))

    for lang in ("en", "de"):
        for b, which in ((brand, "neutral"), (ours, "branded")):
            status, page, policy = pages.show_code(b, lang, "<i>Mac", "12345678")
            scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
            wanted = "'sha256-" + base64.b64encode(hashlib.sha256(scripts[0].encode()).digest()).decode() + "'"
            ok(f"{lang}, {which}: exactly one script, exactly this one is allowed", len(scripts) == page.count("<script") == 1 and policy == STRICT.replace("; style", f"; script-src {wanted}; style"))
            ok(f"{lang}, {which}: script holds no value of this page", scripts[0] == pages.SCRIPT and "1234" not in scripts[0] and "5678" not in scripts[0])
            ok(f"{lang}, {which}: no event attributes, name is masked", not re.search(r"<[^>]*\son\w+=", page.replace(scripts[0], "")) and "&lt;i&gt;Mac" in page and "<i>" not in page)
            warned, button = page.index("class=warning"), page.index("<button")
            ok(f"{lang}, {which}: the warning stands directly above the button", warned < button and page[warned:button].count("</div>") == 1 and page[warned:button].endswith("</div><div class=row>"))
            ok(f"{lang}, {which}: without script the button stays away and the code is there", re.search(r"<button[^>]* hidden[ >]", page) and "1234" in page and "5678" in page and "[hidden]{display:none" in page)
    for name, page in [("confirm", pages.confirm(ours, "de", "<i>Mac", "/a/k/x/continue"))] + [(k, pages.message(ours, "de", k)) for k in pages.TEXTS]:
        ok(f"{name}: no script, policy word for word as before", page[2] == STRICT and "<script" not in page[1])
    ok("GitLab silent is an outage (503), not a refusal", pages.message(brand, "en", "no_answer")[0] == 503)
    ok("link to set up the second factor only there", "https://git.example/2fa" in text(pages.message(brand, "en", "two_factor", "https://git.example/2fa")) and "2fa" not in text(pages.message(brand, "en", "external", "https://git.example/2fa")))
finally:
    shutil.rmtree(T)
ok.finish(102 if os.geteuid() else 101)
