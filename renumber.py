# -*- coding: utf-8 -*-
import re
p = r"C:\Users\abd73\AppData\Local\Temp\opencode\rvs\render.py"
lines = open(p, encoding="utf-8").read().split("\n")
cur = None
for i, line in enumerate(lines):
    m = re.search(r'h\(2, "(\d+)\. ', line)
    if m:
        n = int(m.group(1))
        new = n + 1 if n >= 5 else n
        cur = str(new)
        line = re.sub(r'(h\(2, ")' + str(n) + r'(\. )', lambda mm: mm.group(1) + str(new) + mm.group(2), line)
    if cur and 'c("' in line:
        line = re.sub(r'(c\(")\d+(\.\d+ )', lambda mm: mm.group(1) + cur + mm.group(2), line)
    line = line.replace("slugify('9. Glossaire", "slugify('10. Glossaire")
    # sections list lines: ("5", "...", render_...),
    sm = re.match(r'^(\s*\(")(\d+)(", ")', line)
    if sm and int(sm.group(2)) >= 5:
        line = line.replace(sm.group(1) + sm.group(2) + sm.group(3), sm.group(1) + str(int(sm.group(2)) + 1) + sm.group(3), 1)
    lines[i] = line
open(p, "w", encoding="utf-8", newline="\n").write("\n".join(lines))
