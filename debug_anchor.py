# -*- coding: utf-8 -*-
import sys, re
sys.path.insert(0, r"C:\Users\abd73\AppData\Local\Temp\opencode\rvs")
from render_helpers import slugify
s = open(r"C:\Users\abd73\Desktop\RVS_ENG\README.md", encoding="utf-8").read()
for l in s.split("\n"):
    if l.startswith("## 1."):
        t = re.sub(r"<[^>]+>", "", l).replace("**", "").replace("`", "")
        print("heading", repr(t), repr(slugify(t)))
    if "1. Environnement" in l and l.startswith("- ["):
        print("toc", repr(l))
