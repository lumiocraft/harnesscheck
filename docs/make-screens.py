#!/usr/bin/env python3
"""Rebuild the three README screenshots from real runs.
Needs: Go, python3, google-chrome. Run from the repo root: python3 docs/make-screens.py
Each page is produced from the real file or the real program output, then captured headless."""
import html, subprocess, os, re, sys

root = os.getcwd()
exe = os.path.join(root, "docs", ".build", "harnesscheck")
subprocess.check_call(["go", "build", "-o", exe, "."])
def sh(args, ok=(0, 1)):
    p = subprocess.run(args, capture_output=True, text=True, cwd=root)
    if p.returncode not in ok:
        sys.exit(p.stderr)
    return p.stdout

CSS = """body{margin:0;background:#1f1a17;color:#efe6dc;font:14px/1.45 ui-monospace,Menlo,Consolas,'DejaVu Sans Mono',monospace}
.win{margin:18px;background:#2a2320;border:1px solid #3d332d;border-radius:8px;overflow:hidden}
.bar{background:#3d332d;color:#c9b8a6;padding:7px 14px;font-size:12px}
pre{margin:0;padding:14px 16px;white-space:pre-wrap}
.c{color:#d0543a;font-weight:700}.h{color:#d98a3d;font-weight:700}.m{color:#c9b458;font-weight:700}.l{color:#8fa06a;font-weight:700}.i{color:#9a8f85;font-weight:700}
.d{color:#9a8f85}.b{font-weight:700}.k{color:#c8693f}.s{color:#c9b458}.g{color:#8fa06a}"""

def page(title, body, path):
    open(path, "w").write(f"<!doctype html><meta charset=utf-8><style>{CSS}</style><div class=win><div class=bar>{html.escape(title)}</div><pre>{body}</pre></div>")

def colour_report(t):
    t = html.escape(t)
    for w, c in (("CRITICAL", "c"), ("HIGH    ", "h"), ("MEDIUM  ", "m"), ("LOW     ", "l"), ("INFO    ", "i")):
        t = re.sub(r"^%s" % w, f'<span class="{c}">%s</span>' % w, t, flags=re.M)
    t = re.sub(r"^(Risk score.*|Effective permissions|Findings \(\d+\)|harnesscheck .*)$", r'<span class="b">\1</span>', t, flags=re.M)
    t = re.sub(r"^(\s+)(\S+:\d+)$", r'\1<span class="d">\2</span>', t, flags=re.M)
    return t

def colour_json(t):
    t = html.escape(t)
    t = re.sub(r'(&quot;[^&]*?&quot;)(\s*:)', r'<span class="k">\1</span>\2', t)
    t = re.sub(r':\s(&quot;.*?&quot;)', lambda m: ': <span class="s">%s</span>' % m.group(1), t)
    return t

b = os.path.join(root, "docs", ".build")
# 1: the input, a real config file
cfg = open("examples/risky/.claude/settings.json").read()
mcp = open("examples/risky/.mcp.json").read()
dsh = open("examples/risky/cordis.yml").read()
page("1. input: examples/risky/.claude/settings.json, .mcp.json and cordis.yml (demo values, none are real secrets)",
     colour_json(cfg) + "\n" + colour_json(mcp) + "\n" + html.escape(dsh), f"{b}/s1.html")
# 2: the run
out = sh([exe, "scan", "-no-color", "examples/risky"])
page("2. operation: harnesscheck scan examples/risky   (exit code 1)",
     '<span class="g">$</span> harnesscheck scan examples/risky\n' + colour_report(out), f"{b}/s2.html")
# 2b: the dsh file on its own
out2 = sh([exe, "scan", "-no-color", "examples/risky/cordis.yml"])
page("2b. operation: harnesscheck scan examples/risky/cordis.yml   (DeepSeek Harness file, exit code 1)",
     '<span class="g">$</span> harnesscheck scan examples/risky/cordis.yml\n' + colour_report(out2), f"{b}/s2b.html")
# 3: the HTML report
sh([exe, "scan", "-format", "html", "-o", f"{b}/report.html", "examples/risky"])
for n, w, h in (("s1", 1100, 1750), ("s2", 1100, 1500)):
    subprocess.check_call(["google-chrome", "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
                           f"--window-size={w},{h}", f"--screenshot={root}/docs/{ {'s1':'input','s2':'run'}[n] }.png", f"file://{b}/{n}.html"],
                          stderr=subprocess.DEVNULL)
subprocess.check_call(["google-chrome", "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
                       "--window-size=1100,1500", f"--screenshot={root}/docs/dsh.png", f"file://{b}/s2b.html"], stderr=subprocess.DEVNULL)
subprocess.check_call(["google-chrome", "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
                       "--window-size=960,1500", f"--screenshot={root}/docs/report.png", f"file://{b}/report.html"], stderr=subprocess.DEVNULL)
print("done")
