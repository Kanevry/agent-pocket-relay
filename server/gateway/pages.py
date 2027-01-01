#!/usr/bin/env python3
"""The pages people see in the browser while they enrol: one design, English and German, optional branding by the operator.

Branding is two files in /etc/relay/branding, both optional: branding.json (name, colours, contact) and logo.svg. They are
checked once at the start. If anything is wrong with them, the page stays neutral and enrolment goes on.
`python3 pages.py DIRECTORY` says whether they are accepted.

Nothing is loaded from anywhere. The only script is SCRIPT, on the page with the code, and the browser is told its hash.
"""
import base64
import hashlib
import html
import json
import os
import re
import sys
import xml.etree.ElementTree as ElementTree

# --- design: begin
NEUTRAL = {"name": "Relay", "accent": "#1c1c1e", "accent_text": "#ffffff", "accent_dark": "#f2f2f4", "accent_dark_text": "#1c1c1e",
           "logo_color": "#1c1c1e", "logo_color_dark": "#f2f2f4",
           "background": "#fafafa", "text": "#1c1c1e", "background_dark": "#161618", "text_dark": "#f2f2f4"}
TEXTS = {
    "nothing": (404, {
        "en": ("Nothing here", "To connect a computer, start on that computer. It shows you the right link."),
        "de": ("Hier ist nichts", "Um einen Computer zu verbinden, fang an diesem Computer an. Er zeigt dir den richtigen Link.")}),
    "expired": (404, {
        "en": ("This link is no longer valid", "It has expired or was used already. Please start again on your computer."),
        "de": ("Dieser Link gilt nicht mehr", "Er ist abgelaufen oder wurde schon benutzt. Fang bitte an deinem Computer neu an.")}),
    "cancelled": (400, {
        "en": ("Sign-in not finished", "It expired or was cancelled. Please start again on your computer."),
        "de": ("Anmeldung nicht abgeschlossen", "Sie ist abgelaufen oder wurde abgebrochen. Fang bitte an deinem Computer neu an.")}),
    "failed": (502, {
        "en": ("Signing in with GitLab did not work", "Your computer is not connected. Please start again there."),
        "de": ("Die Anmeldung mit GitLab hat nicht geklappt", "Dein Computer ist nicht verbunden. Fang dort bitte neu an.")}),
    "two_factor": (403, {
        "en": ("Please switch on two-factor authentication first", "This relay only accepts GitLab accounts that use it. Set it up, then start again on your computer."),
        "de": ("Schalte bitte zuerst die Zwei-Faktor-Anmeldung ein", "Dieses Relay nimmt nur GitLab-Konten an, die sie verwenden. Richte sie ein und fang dann an deinem Computer neu an.")}),
    "external": (403, {
        "en": ("External accounts are not allowed here", "Your GitLab account is marked as external. {contact}"),
        "de": ("Externe Konten sind hier nicht zugelassen", "Dein GitLab-Konto ist als extern markiert. {contact}")}),
    "not_member": (403, {
        "en": ("Your account is not enabled yet", "You need access first. {contact} Then start again on your computer."),
        "de": ("Dein Konto ist noch nicht freigeschaltet", "Du brauchst zuerst eine Freigabe. {contact} Fang danach an deinem Computer neu an.")}),
    "inactive": (403, {
        "en": ("Your GitLab account is not active", "Please ask the people who run your GitLab."),
        "de": ("Dein GitLab-Konto ist nicht aktiv", "Wende dich bitte an die Verwaltung eures GitLab.")}),
    "no_answer": (503, {
        "en": ("GitLab did not answer", "We could not check your account. Please start again on your computer in a few minutes."),
        "de": ("GitLab hat nicht geantwortet", "Wir konnten dein Konto nicht prüfen. Fang bitte in ein paar Minuten an deinem Computer neu an.")}),
}
AGAIN = {"expired", "cancelled", "failed", "two_factor", "not_member", "no_answer"}
CONTACT = {"en": "Ask the team that runs this relay.", "de": "Wende dich an das Team, das dieses Relay betreibt."}
WORDS = {
    "en": {"confirm": "Did you just start this yourself?", "wants": "This computer wants to connect to your account:",
           "confirm_warning": "No, or this is not your computer?", "confirm_warning_text": "Then close this page, also if somebody sent you the link. Nothing is connected unless you sign in. Is a terminal of yours still waiting? Stop it with Ctrl and C.",
           "sign_in": "Yes, sign in with GitLab",
           "code": "Type this code on your computer", "waits": "You are signed in. This computer is waiting for the code:",
           "short": "The code works once, until ten minutes after you started.",
           "copy": "Copy code", "copied": "Copied",
           "code_warning": "Tell nobody this code.",
           "code_warning_text": "Use it only if you started this yourself, on that computer. Did somebody send you the link, or ask for the code? Then close this page.",
           "set_up": "Set it up in GitLab",
           "again": "Is the terminal there still waiting for a code? Press Ctrl and C first."},
    "de": {"confirm": "Hast du das gerade selbst gestartet?", "wants": "Dieser Computer möchte sich mit deinem Konto verbinden:",
           "confirm_warning": "Nein, oder das ist nicht dein Computer?", "confirm_warning_text": "Dann schließ diese Seite, auch wenn dir jemand den Link geschickt hat. Ohne deine Anmeldung wird nichts verbunden. Wartet bei dir noch ein Terminal? Brich es mit Ctrl und C ab.",
           "sign_in": "Ja, mit GitLab anmelden",
           "code": "Tipp diesen Code an deinem Computer ein", "waits": "Du bist angemeldet. Dieser Computer wartet auf den Code:",
           "short": "Der Code gilt einmal, bis zehn Minuten nach dem Start.",
           "copy": "Code kopieren", "copied": "Kopiert",
           "code_warning": "Sag diesen Code niemandem.",
           "code_warning_text": "Verwende ihn nur, wenn du selbst an diesem Computer angefangen hast. Hat dir jemand den Link geschickt oder fragt nach dem Code? Dann schließ diese Seite.",
           "set_up": "In GitLab einrichten",
           "again": "Wartet dort das Terminal noch auf einen Code? Drück zuerst Ctrl und C."},
}
SCRIPT = """(()=>{const b=document.getElementById("copy"),c=document.getElementById("code"),s=document.getElementById("copied"),n=b.textContent;let t;
b.hidden=false;b.style.minWidth=b.offsetWidth+"px";
b.onclick=async()=>{clearTimeout(t);s.textContent="";try{await navigator.clipboard.writeText(c.textContent.replace(/\\D/g,""))}
catch(e){getSelection().selectAllChildren(c);return}
b.textContent=s.textContent=b.dataset.done;t=setTimeout(()=>{b.textContent=n;s.textContent=""},2500)}})()"""
STYLE = """:root{color-scheme:light dark;--bg:%(background)s;--text:%(text)s;--accent:%(accent)s;--on-accent:%(accent_text)s;--logo:%(logo_color)s;
--warn:#fff4d6;--warn-text:#2b2100;--warn-line:#a87a0f}
@media(prefers-color-scheme:dark){:root{--bg:%(background_dark)s;--text:%(text_dark)s;--accent:%(accent_dark)s;--on-accent:%(accent_dark_text)s;--logo:%(logo_color_dark)s;
--warn:#241b03;--warn-text:#ffeec2;--warn-line:#b98a1c}}
*{box-sizing:border-box}
[hidden]{display:none!important}
html{-webkit-text-size-adjust:100%%;text-size-adjust:100%%}
body{margin:0 auto;max-width:37rem;padding:clamp(1.5rem,7vh,4.5rem) 1.5rem 3rem;background:var(--bg);color:var(--text);
font:400 1.125rem/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
header{margin-bottom:clamp(2rem,6vh,3.25rem);font-weight:500}
header svg{display:block;width:7rem;height:auto;fill:var(--logo);color:var(--text)}
h1{margin:0 0 .9rem;font-size:clamp(1.75rem,1.45rem + 1.3vw,2.25rem);line-height:1.18;letter-spacing:-.018em;font-weight:500;text-wrap:balance}
p{margin:0;text-wrap:pretty}
.again{margin-top:.75rem}
.name{margin-top:.15rem;font-weight:500;overflow-wrap:anywhere}
.code{width:max-content;max-width:100%%;margin:1.75rem 0 1rem;word-spacing:-.38em;font:500 clamp(2.5rem,12.5vw,4.25rem)/1 ui-monospace,"SF Mono",Menlo,Consolas,monospace;
font-variant-numeric:tabular-nums slashed-zero;-webkit-user-select:all;user-select:all}
.code span{display:inline-block;margin-bottom:.1em;padding:.32em .3em;border-radius:.3em;background:var(--accent);color:var(--on-accent);letter-spacing:.04em}
.row{display:flex;align-items:center;gap:.75rem 1.1rem}
.row p{text-wrap:balance}
.warning{margin:1.75rem 0;padding:1.05rem 1.25rem 1.15rem;border:1px solid var(--warn-line);border-radius:.9rem;background:var(--warn);color:var(--warn-text)}
.warning strong{display:block;font-weight:600;line-height:1.35;margin-bottom:.2rem}
.button{display:inline-block;margin-top:1.75rem;padding:.8rem 1.6rem;border:0;border-radius:1.75rem;background:var(--accent);color:var(--on-accent);font:inherit;font-weight:500;text-align:center;text-decoration:none;cursor:pointer}
.warning+.button{margin-top:0}
.row .button{flex:none;margin:0;min-height:2.75rem;padding:.5rem 1.3rem}
.button:hover{text-decoration:underline;text-underline-offset:.2em}
:focus-visible{outline:3px solid var(--text);outline-offset:3px}
.heard{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%%);white-space:nowrap;user-select:none;-webkit-user-select:none}
@media(max-width:26rem){body{padding-top:1rem;line-height:1.5}header{margin-bottom:1.1rem}header svg{width:6rem}h1{margin-bottom:.6rem}.warning{margin:.9rem 0;padding:.7rem 1rem .8rem}
.code{margin:.9rem 0 .4rem;font-size:min(12.5vw,3.25rem)}.code span{padding:.32em .2em;letter-spacing:0}
.row .button{padding:.5rem 1rem}.row p{font-size:1rem;line-height:1.35}}
@media(forced-colors:active){.button,.code span{border:2px solid}}"""
# --- design: end
TEXTS["setup"] = (502, {
    "en": ("This relay is not set up completely", "It is not your fault. The people who run it have to change a setting in GitLab. {contact}"),
    "de": ("Dieses Relay ist noch nicht fertig eingerichtet", "Es liegt nicht an dir. Wer es betreibt, muss in GitLab eine Einstellung ändern. {contact}")})
POLICY = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
COPY_POLICY = POLICY.replace("; style", f"; script-src 'sha256-{base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()}'; style")

# ---- Branding: everything that is not expressly allowed is refused

LOGO_COLOURS = {"logo_color": "text", "logo_color_dark": "text_dark"}  # may be left out, then as the text
COLOURS = [k for k in NEUTRAL if k != "name" and k not in LOGO_COLOURS]
READABLE = [("text", "background", 4.5), ("accent_text", "accent", 4.5), ("logo_color", "background", 3),   # WCAG 2: text 4.5, shapes 3
            ("text_dark", "background_dark", 4.5), ("accent_dark_text", "accent_dark", 4.5), ("logo_color_dark", "background_dark", 3)]
NUMBER = r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?"   # only one way to read a number, otherwise a mistake takes for ever
NUMBERS = rf"{NUMBER}(?:[\s,]+{NUMBER})*"
PAINT = r"#[0-9a-fA-F]{3}|#[0-9a-fA-F]{6}|none|currentColor"
SHAPES = {"svg", "g", "path", "rect", "circle", "ellipse", "polygon"}
ATTRIBUTES = {
    **dict.fromkeys(("x", "y", "width", "height", "cx", "cy", "r", "rx", "ry", "stroke-width", "opacity", "fill-opacity", "stroke-opacity"), NUMBER),
    **dict.fromkeys(("viewBox", "points"), NUMBERS), **dict.fromkeys(("fill", "stroke"), PAINT), **dict.fromkeys(("fill-rule", "clip-rule"), "nonzero|evenodd"),
    "d": r"[MmLlHhVvCcSsQqTtAaZz0-9eE+\-.,\s]+", "transform": rf"(?:(?:matrix|translate|scale|rotate|skewX|skewY)\({NUMBERS}\)\s*)+",
    "stroke-linecap": "butt|round|square", "stroke-linejoin": "miter|round|bevel",
}


def read(path, most):
    with open(path, "rb") as f:
        data = f.read(most + 1)
    if len(data) > most:
        raise ValueError(f"{os.path.basename(path)} is larger than {most} bytes")
    return data.decode("utf-8")


def there(path):
    """Is it there? A directory that cannot be entered is an error, not a no."""
    try:
        os.lstat(path)
        return True
    except FileNotFoundError:
        return False


def line(value, most, what):
    if not isinstance(value, str) or not 0 < len(value) <= most or not value.isprintable():
        raise ValueError(f"{what} must be 1 to {most} printable characters")
    return value


def contrast(a, b):
    """As WCAG 2 defines it: 1 (the same) to 21 (black on white)."""
    def light(colour):
        parts = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        return sum(w * (p / 12.92 if p <= 0.04045 else ((p + 0.055) / 1.055) ** 2.4) for w, p in zip((0.2126, 0.7152, 0.0722), parts))
    high, low = sorted((light(a), light(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def shape(element, outermost=False):
    """Writes an element anew from what is allowed. Nothing of the file is passed on as it is."""
    space, _, tag = element.tag.rpartition("}")
    if space != "{http://www.w3.org/2000/svg" or tag not in SHAPES or outermost != (tag == "svg"):
        raise ValueError(f"logo.svg: <{tag[:30]}> is not allowed")
    if (element.text or "").strip() or (element.tail or "").strip():
        raise ValueError("logo.svg: text is not allowed, turn letters into paths")
    for name, value in element.items():
        if name not in ATTRIBUTES or not re.fullmatch(ATTRIBUTES[name], value.strip()):
            raise ValueError(f"logo.svg: attribute {name[:30]} is not allowed, or not with this value")
    attributes = "".join(f' {n}="{html.escape(v.strip())}"' for n, v in element.items() if not (outermost and n in ("width", "height")))
    return f"<{tag}{attributes}%s>{''.join(shape(e) for e in element)}</{tag}>"


def read_logo(path, name):
    text = read(path, 20480)
    if "<!" in text:   # document types, entities, comments
        raise ValueError("logo.svg: <! is not allowed")
    root = ElementTree.fromstring(text)
    if "viewBox" not in root.attrib:
        raise ValueError("logo.svg needs a viewBox")
    return shape(root, True).replace("%s", f' role="img" aria-label="{html.escape(name)}"', 1).replace("%s", "")


def read_brand(directory):
    brand = {**NEUTRAL, "contact": dict(CONTACT), "logo": None}
    file, logo = directory + "/branding.json", directory + "/logo.svg"
    if there(file):
        given = json.loads(read(file, 10240))
        if not isinstance(given, dict):
            raise ValueError("branding.json must be an object")
        if unknown := set(given) - set(brand) | set(given) & {"logo"}:
            raise ValueError(f"branding.json: unknown key {sorted(unknown)[0][:30]!r}")
        if "name" in given:
            brand["name"] = line(given["name"], 40, "name")
        colours = {k: given[k] for k in (*COLOURS, *LOGO_COLOURS) if k in given}
        if colours and set(COLOURS) - set(colours):
            raise ValueError(f"branding.json: give all of these colours or none: {', '.join(COLOURS)}")
        if colours:
            colours = {**{k: colours[v] for k, v in LOGO_COLOURS.items()}, **colours}
        for key, value in colours.items():
            if not isinstance(value, str) or not re.fullmatch("#[0-9a-fA-F]{6}", value):
                raise ValueError(f"{key} must look like #1a2b3c")
        brand.update(colours)
        for a, b, least in READABLE:
            if contrast(brand[a], brand[b]) < least:
                raise ValueError(f"{a} is hard to see on {b}: contrast below {least}")
        contact = given.get("contact", {})
        if not isinstance(contact, dict) or set(contact) - set(CONTACT):
            raise ValueError("contact must be an object with en, de or both")
        brand["contact"].update({k: line(v, 200, "contact") for k, v in contact.items()})
    if there(logo):
        brand["logo"] = read_logo(logo, brand["name"])
    return brand


def load_brand(directory):
    """Returns (brand, None), or (neutral brand, what is wrong). Never raises: enrolment matters more than looks."""
    try:
        return read_brand(directory), None
    except Exception as e:
        return {**NEUTRAL, "contact": dict(CONTACT), "logo": None}, f"{type(e).__name__}: {str(e)[:200]}"


# ---- Pages: each returns (HTTP status, HTML, Content-Security-Policy)

def language(accept):
    """The first of German and English in Accept-Language, otherwise English."""
    m = re.search(r"(?:^|,)\s*(de|en)(?![a-z0-9])", accept or "", re.I)
    return m[1].lower() if m else "en"


def warning(title, text):
    return f"<div class=warning><strong>{title}</strong>{text}</div>"


def render(brand, lang, heading, body):
    name = html.escape(brand["name"])
    return (f'<!doctype html><html lang={lang}><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">'
            f"<title>{heading} · {name}</title><style>{STYLE % brand}</style>"
            f"<header>{brand['logo'] or name}</header><main><h1>{heading}</h1>{body}</main></html>")


def message(brand, lang, key, two_factor_url=None):
    status, texts = TEXTS[key]
    heading, text = texts[lang]
    text = text.replace("{contact}", html.escape(brand["contact"][lang]))
    again = f"<p class=again>{WORDS[lang]['again']}</p>" if key in AGAIN else ""
    link = f'<a class=button href="{html.escape(two_factor_url)}">{WORDS[lang]["set_up"]}</a>' if key == "two_factor" and two_factor_url else ""
    return status, render(brand, lang, heading, f"<p>{text}</p>{again}{link}"), POLICY


def confirm(brand, lang, computer, link):
    w = WORDS[lang]
    return 200, render(brand, lang, w["confirm"], f"<p>{w['wants']}</p><p class=name>{html.escape(computer)}</p>"
                       + warning(w["confirm_warning"], w["confirm_warning_text"])
                       + f'<a class=button href="{html.escape(link)}">{w["sign_in"]}</a>'), POLICY


def show_code(brand, lang, computer, code):
    w = WORDS[lang]
    spoken = ", ".join(" ".join(part) for part in (code[:4], code[4:]))  # digit by digit, not as two large numbers
    # The warning comes directly before the button: whoever is asked for the code by somebody else reads it first.
    return 200, render(brand, lang, w["code"], f"<p>{w['waits']}</p><p class=name>{html.escape(computer)}</p>"
                       f"<p class=heard>{spoken}</p><p class=code id=code aria-hidden=true><span>{code[:4]}</span> <span>{code[4:]}</span></p>"
                       + warning(w["code_warning"], w["code_warning_text"])
                       + f'<div class=row><button class=button id=copy type=button hidden data-done="{w["copied"]}">{w["copy"]}</button><p>{w["short"]}</p></div>'
                       f"<p class=heard id=copied role=status></p><script>{SCRIPT}</script>"), COPY_POLICY


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: pages.py DIRECTORY")
    _, problem = load_brand(sys.argv[1])
    for found, need, mode in (("", 0o1, 755), ("/branding.json", 0o4, 644), ("/logo.svg", 0o4, 644)):   # the service is not root
        if not problem and there(sys.argv[1] + found) and not os.stat(sys.argv[1] + found).st_mode & need:
            problem = f"{sys.argv[1] + found} is closed for the service, use chmod {mode}"
    print(problem or "accepted")
    sys.exit(bool(problem))
