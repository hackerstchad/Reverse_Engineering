# -*- coding: utf-8 -*-
import re, collections
p = r"C:\Users\abd73\Desktop\RVS_ENG\README.md"
s = open(p, encoding="utf-8").read()
lines = s.split("\n")
print("lignes", len(lines), "octets", len(s.encode("utf-8")))
cjk = re.compile(r"[\u3400-\u9fff\uf900-\ufaff\u3040-\u30ff\uac00-\ud7af]")
emo = re.compile(r"[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F\u2190-\u21FF\u2B00-\u2BFF]")
for name, pat in [("CJK", cjk), ("EMOJI", emo)]:
    hits = [(i, l[:150]) for i, l in enumerate(lines, 1) if pat.search(l)]
    print(name, len(hits), hits[:10])
spans = re.findall(r"<span[^>]*>", s)
print("spans", len(spans), "closes", s.count("</span>"))
print("fences", sum(1 for l in lines if l.lstrip().startswith("```")))
hs = [(i, l) for i, l in enumerate(lines, 1) if l.startswith("#")]
print("headings", len(hs))
print("h1", [l for i, l in hs if l.startswith("# ")])
print("h2", [(i, l[:110]) for i, l in hs if l.startswith("## ")])
print("tabs", sum(1 for l in lines if "\t" in l), "trailing", sum(1 for l in lines if l.endswith(" ")))
for pat in ['r"""', "\\n", "TODO", "FIXME", "None", "'jaune'"]:
    print(pat, s.count(pat))
# verifier coloration inline des mots importants
colored = re.findall(r'<span style="color:#[0-9A-Fa-f]{6}">\*\*[^*]+\*\*</span>', s)
print("colored_spans", len(colored))
print("sample", colored[:5])
# Ancres TOC vs titres reels
from render_helpers import slugify
titles = [re.sub(r"<[^>]+>", "", l.lstrip("# ")).replace("**", "").replace("`", "") for i, l in hs]
slugs = set(slugify(t) for t in titles)
toc = re.findall(r"\]\(#([a-z0-9_\-]+)\)", s)
missing = collections.Counter(x for x in toc if x not in slugs)
print("toc_links", len(toc), "missing_anchors", len(missing), missing.most_common(10))
# Doubles colorations ou spans mal formes
bad = [l for l in lines if "<span" in l and "</span>" not in l]
print("unclosed_span_lines", len(bad), bad[:3])
print("nested_spans", s.count("<span style=\"color:#") - s.count("</span>"))
