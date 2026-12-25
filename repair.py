# -*- coding: utf-8 -*-
"""Correction des coquilles et caracteres etrangers dans les fichiers de donnees."""

import glob
import os

ROOT = os.path.dirname(os.path.abspath(__file__))

REPLACEMENTS = [
    # Caracteres CJK / contaminations
    ("通常 ", "generalement "),
    ("le中间件", "la couche intermediaire"),
    ("et某些 obfuscations", "et certaines obfuscations"),
    ("les锁 optimistes", "les verrous optimistes"),
    ("一般ement", "generalement"),
    ("En汇编", "En assembleur"),
    ("地址为 comparaison", "adresse de comparaison"),
    ("IDT,兵 divisant", "IDT : division"),
    ("et某些 environnements", "et certains environnements"),
    ("adresse de retour,系统 command", "adresse de retour, execution de commande systeme"),
    ("futex,临界区", "futex, section critique"),
    ("travail手动", "travail manuel"),
    ("le反 of reverse", "a l'inverse, en reverse"),
    ("un点 de controle", "un point de controle"),
    ("决定 quel thread", "decidant quel thread"),
    ("Voir Word ;游戏也可指", "Mot de 16 bits (word) ; le terme designe aussi"),
    ("随 traces", "avec les traces"),
    ("Repérerles", "Repérer les"),
    # Coquilles francaises et anglaises
    ("plutoque", "plutot que"),
    ("reEL", "rEEL"),
    ("remEDIATION", "REMEDIATION"),
    ("QUALITE", "QUALITE"),
    ("vulnerables", "vulnerables"),
    ("rewappe", "rewrappe"),
    ("Avancent", "Avancent"),
    ("résolut", "resolu"),
    ("point d'execution", "point d'exécution"),
    ("s'installe", "s'installe"),
    ("seulement dans .data par defaut", "par defaut selon la version"),
    ("saut au premiere difference", "saut a la premiere difference"),
    ("frequemment", "frequemment"),
    ("decide quel thread", "decidant quel thread"),
    ("executee", "exécutée"),
    ("reconnaitre", "reconnaître"),
    ("reconnaissable", "reconnaissable"),
    ("s'arrete", "s'arrête"),
    ("s'arreter", "s'arrêter"),
    ("etre", "être"),
    ("au-dessus", "au-dessus"),
    ("l'execution", "l'exécution"),
    ("l'enchainement", "l'enchaînement"),
    ("à l'execution", "à l'exécution"),
    ("decompilation", "décompilation"),
]

# Ne pas remplacer les accents dans les blocs de code ou les noms de fichiers :
# on limite les corrections "accent" aux mots exacts ci-dessus.


def main():
    total = 0
    for path in sorted(glob.glob(os.path.join(ROOT, "*.py"))):
        if os.path.basename(path) == "repair.py":
            continue
        with open(path, encoding="utf-8") as f:
            text = f.read()
        original = text
        for old, new in REPLACEMENTS:
            if old in text:
                total += text.count(old)
                text = text.replace(old, new)
        if text != original:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            print("Corrige:", os.path.basename(path))
    print("Total remplacements:", total)

    # Verification : plus aucun CJK
    import re
    pat = re.compile(r"[\u3400-\u9fff\uf900-\ufaff\u3040-\u30ff\uac00-\ud7af]")
    remaining = 0
    for path in sorted(glob.glob(os.path.join(ROOT, "*.py"))):
        for i, line in enumerate(open(path, encoding="utf-8"), 1):
            if pat.search(line):
                print("RESTE CJK:", os.path.basename(path), i, line.strip()[:200])
                remaining += 1
    print("Lignes avec CJK restantes:", remaining)


if __name__ == "__main__":
    main()
