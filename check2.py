# -*- coding: utf-8 -*-
import re
p = r"C:\Users\abd73\Desktop\RVS_ENG\README.md"
lines = open(p, encoding="utf-8").read().split("\n")
in_code = False
span_in_code = []
bad_fences = []
for i, l in enumerate(lines, 1):
    if l.lstrip().startswith("```"):
        in_code = not in_code
        continue
    if in_code and "<span" in l:
        span_in_code.append((i, l[:150]))
print("spans_in_code", len(span_in_code), span_in_code[:10])
print("literal_backslash_n", [(i, l[:140]) for i, l in enumerate(lines, 1) if "\\n" in l][:20])
# inspect first 60 lines and a glossary block
print("\n--- HEAD ---")
print("\n".join(lines[:48]))
