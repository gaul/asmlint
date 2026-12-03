#!/usr/bin/env python3
#
# Documentation checks, run by `make test`. The documents describe
# the code by name and by number, and nothing else ties them to it:
#
#   1. Every link between the Markdown files resolves: the file
#      exists and, for a `#fragment`, has a heading with that anchor.
#   2. Every analysis section of analyses.md is linked from the
#      README's table of analyses.
#   3. Every finding name armlint reports appears in analyses.md.
#      The names are the strings the checks assign to a finding's
#      `name` and the names in the fixtures' summaries. Names that
#      predate this check and are documented under other wording are
#      listed in doc_check_legacy_names.txt; that list may only
#      shrink, and a legacy name that is now documented must leave it.
#   4. The forward scan's length in design.md is LIVENESS_WINDOW.
#
# Exit status: 0 passed, 1 a check failed.

import glob
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
DOCS = ["README.md", "design.md", "modes.md", "tools.md", "analyses.md",
        "TODO.md"]
LEGACY = os.path.join("scripts", "doc_check_legacy_names.txt")

failures = []


def fail(msg):
    failures.append(msg)


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


def anchor(heading):
    """GitHub's anchor for a heading: lowercase, punctuation dropped,
    spaces to hyphens."""
    t = re.sub(r"[^a-z0-9 \-_]", "", heading.lower())
    return t.replace(" ", "-")


def headings(text):
    out = []
    fenced = False
    for line in text.split("\n"):
        if line.startswith("```"):
            fenced = not fenced
        m = re.match(r"#+ (.*)", line)
        if m and not fenced:
            out.append(m.group(1))
    return out


texts = {d: read(d) for d in DOCS}
anchors = {d: {anchor(h) for h in headings(t)} for d, t in texts.items()}

# 1. Links.
for doc, text in texts.items():
    for m in re.finditer(r"\]\(([^)\s]*)\)", text):
        target = m.group(1)
        if re.match(r"[a-z]+:", target):
            continue                    # http:, https:, mailto:
        path, _, frag = target.partition("#")
        dest = path or doc
        if path and not os.path.exists(os.path.join(ROOT, path)):
            fail(f"{doc}: link to missing file: ({target})")
        elif frag and dest in anchors and frag not in anchors[dest]:
            fail(f"{doc}: no heading for the link ({target})")

# 2. The README's table covers analyses.md.
linked = set(re.findall(r"\]\(analyses\.md#([^)]*)\)", texts["README.md"]))
for h in re.findall(r"^## (.*)$", texts["analyses.md"], re.M):
    if h.startswith("Appendix"):
        continue
    if anchor(h) not in linked:
        fail(f"README.md: no table row links to analyses.md's \"{h}\"")

# 3. Finding names.
names = set()
source = read("armlint.c")
for m in re.finditer(r"(?:->|\.)name\s*=\s*([^;]+);", source):
    # Adjacent string literals are one name; a conditional has several.
    for run in re.finditer(r'"(?:[^"\\]|\\.)*"(?:\s*"(?:[^"\\]|\\.)*")*',
                           m.group(1)):
        names.add("".join(re.findall(r'"((?:[^"\\]|\\.)*)"', run.group(0))))
for path in glob.glob(os.path.join(ROOT, "fixtures", "*.expected")):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if "by type:" in text:
        block = text.split("by type:")[1].split("\n\n")[0]
        for line in block.strip().split("\n"):
            m = re.match(r"\s*\d+\s+(.*)", line)
            if m:
                names.add(m.group(1))

documented = " ".join(texts["analyses.md"].split())
legacy = {line for line in read(LEGACY).split("\n")
          if line and not line.startswith("#")}
for name in sorted(names):
    if name in documented:
        if name in legacy:
            fail(f"{LEGACY}: \"{name}\" is documented now; remove it")
    elif name not in legacy:
        fail(f"analyses.md: finding name not mentioned: \"{name}\"")
for name in sorted(legacy - names):
    fail(f"{LEGACY}: \"{name}\" is no longer a finding name; remove it")

# 4. The scan length.
m = re.search(r"#define LIVENESS_WINDOW (\d+)", source)
d = re.search(r"bounded forward scan \((\d+)\s+instructions\)",
              texts["design.md"])
if not m or not d:
    fail("design.md: the forward scan's length is no longer stated "
         "as \"bounded forward scan (N instructions)\"")
elif m.group(1) != d.group(1):
    fail(f"design.md: the forward scan is {d.group(1)} instructions; "
         f"LIVENESS_WINDOW is {m.group(1)}")

if failures:
    for msg in failures:
        print(msg, file=sys.stderr)
    print(f"docs: {len(failures)} failed", file=sys.stderr)
    sys.exit(1)
print(f"docs: passed ({len(names)} finding names, "
      f"{len(legacy)} documented under other wording)")
