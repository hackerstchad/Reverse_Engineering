# -*- coding: utf-8 -*-
"""Livres, cours, plateformes CTF, documentation officielle et parcours progressif."""

RESOURCES_CONTENT = r"""
# Ressources, <span style="color:#FFB86C">**livres**</span>, <span style="color:#50FA7B">**cours**</span> et <span style="color:#8BE9FD">**parcours**</span>

> [LEGAL] Toute ressource ci-dessous est destinee a l'apprentissage, a la recherche defensive, a l'audit autorise et aux CTF. N'appliquez jamais une technique sur un systeme ou un logiciel sans autorisation ecrite explicite.

---

## 1. <span style="color:#50FA7B">**Parcours d'apprentissage progressif (12 semaines)**</span>

Le reverse engineering demande trois competences simultanees : lire du code machine, comprendre les systemes d'exploitation, et formuler des hypotheses. Le parcours suivant alterne theorie et exercices concrets sur Arch Linux.

| Semaine | Theme | Objectif pratique | Livres / cours associes |
|---|---|---|---|
| 1 | Architecture x86-64, registres, pile, ABI | Ecrire `hello.asm` en NASM, assembler, tracer `syscall` avec `strace` | CS:APP chap. 3 ; Arch Wiki NASM |
| 2 | C et compilation | Compiler `lab.c` en -O0/-O2, comparer `objdump -d -M intel`, reconnaitre prologue/epilogue | CS:APP chap. 3 & 5 ; gcc docs |
| 3 | Format ELF, sections, segments, symboles | Decoder `readelf -h/-l/-S/-d` a la main sur 3 binaires ; retrouver `main` sans symboles | ELF specification ; LIEF docs |
| 4 | Debogage GDB / pwndbg | Poser breakpoints, lire registres/pile, patcher un octet en memoire, analyser un core dump | GDB manual ; pwndbg docs |
| 5 | Desassemblage / decompilation | Analyse complete d'un crackme `strings` + xref + pseudo-C dans Ghidra | Ghidra docs ; Beginning RE chap. 1-4 |
| 6 | Syscalls Linux et noyau | Ecrire un parseur de `strace`, reconnaitre `openat/mmap/ptrace/prctl` | Linux man-pages ; Understanding Linux Kernel |
| 7 | Format PE, Windows API, x64dbg | Analyser un crackme PE dans une VM Windows isolee, lire IAT/TEB/PEB | PE/COFF spec ; x64dbg docs |
| 8 | Exploitation memoire en lab | Stack overflow, canary, NX, ASLR, ret2libc, ROP avec pwntools | Hacking: The Art of Exploitation ; ROP Emporium |
| 9 | Tas glibc et vulnerabilites modernes | tcache poisoning, use-after-free, Safe-Linking, double free dans des labs | Heap Exploitation (guy-in-the-middle) ; how2heap |
| 10 | Python, Java, .NET, Go, Rust | Decompiler un `.pyc`, un `.jar`, un `.dll`, retrouver `main` dans un binaire Go | Docs par runtime ; OWASP |
| 11 | Android / firmware / reseau | Decompiler un APK (jadx), hooker avec Frida, extraire un firmware avec binwalk | Frida docs ; binwalk docs |
| 12 | Malware, obfuscation, rapport final | Analyser un echantillon en VM isolee, ecrire une regle YARA et un rapport complet | Practical Malware Analysis ; MITRE ATT&CK |

### Exercices hebdomitaires concrets

1. **Semaine 1** : ecrire un programme NASM x86-64 qui affiche `argc` puis chaque `argv[i]` en utilisant uniquement `syscall` (write=1, exit=60). Verifier avec `strace`.
2. **Semaine 2** : compiler une fonction `sum(char *s)` qui additionne les chiffres d'une chaine, en `-O0` puis `-O3` ; annoter chaque instruction (load, borne, boucle, retour).
3. **Semaine 3** : sur `/bin/ls`, relever `e_type`, `e_entry`, `e_phnum`, `PT_INTERP`, `PT_GNU_STACK`, `PT_GNU_RELRO`, `DT_NEEDED`, et calculer l'offset fichier de `main` a partir de `e_entry`.
4. **Semaine 4** : deboguer un programme qui boucle indefiniment ; localiser la boucle, modifier le compteur dans GDB, continuer jusqu'a `exit(0)`.
5. **Semaine 5** : resoudre un crackme de type `serial = f(username)` avec Ghidra puis ecrire un keygen Python de 20 lignes.
6. **Semaine 6** : tracer avec `strace -f -e trace=%file,%network` un programme qui telecharge un fichier et ecrire un rapport d'IOC (fichiers, URL, fd).
7. **Semaine 7** : dans une VM Windows, ouvrir un crackme PE avec x64dbg, identifier l'import `GetDlgItemTextA`, poser un breakpoint et lire le mot de passe en memoire.
8. **Semaine 8** : sur un binaire `-no-pie -fno-stack-protector -z norelro`, trouver l'offset de l'adresse de retour avec `cyclic`, puis appeler `system("/bin/sh")` par ROP.
9. **Semaine 9** : sur un lab how2heap, reproduire un tcache poisoning (avec et sans Safe-Linking) et documenter les chains `fd`/`next`.
10. **Semaine 10** : recuperer le code source approximatif d'un `.pyc` et d'un `.jar` obfusques legerement, puis comparer avec l'execution instrumentee.
11. **Semaine 11** : extraire un firmware avec `binwalk -Me`, identifier l'architecture de `/usr/sbin/httpd`, trouver une commande `system()` dans Ghidra.
12. **Semaine 12** : analyser un echantillon de recherche dans une VM isolee, produire une regle YARA + un rapport de 5 pages avec hashs, IOC, TTP et recommandations.

---

## 2. <span style="color:#FFB86C">**Livres de reference**</span> (avec liens)

### 2.1 Fondamentaux, architecture et compilation

| Livre | Auteur | Niveau | Pourquoi le lire | Lien |
|---|---|---|---|---|
| <span style="color:#50FA7B">**Computer Systems: A Programmer's Perspective (CS:APP3e)**</span> | Randal E. Bryant, David R. O'Hallaron | Debutant -> avance | La bible : representation des nombres, assembleur x86-64, liaison, chargement, pile, virtualisation memoire, concurrence. A lire en premier. | https://csapp.cs.cmu.edu/3e/home.html |
| <span style="color:#50FA7B">**The Art of Assembly Language**</span> | Randall Hyde | Debutant | Pedagogie extreme sur l'assembleur, les adresses, les piles et les conventions ; meme si oriente HLA, les concepts sont transferables a NASM/GAS. | https://asm.sourceforge.net/intro.html |
| <span style="color:#50FA7B">**Programming from the Ground Up**</span> | Jonathan Bartlett | Debutant | Apprendre x86 et Linux en ecrivant ses propres fonctions (printf, malloc) en assembleur GAS. | https://download.savannah.gnu.org/releases/pgubook/ |
| <span style="color:#50FA7B">**System V Application Binary Interface AMD64**</span> | The ABI Group | Reference | Specification officielle de l'ABI : arguments, registres, alignement, relocations, TLS, DWARF. | https://gitlab.com/x86-psABIs/x86-64-ABI |
| <span style="color:#50FA7B">**Intel 64 and IA-32 Architectures Software Developer's Manual**</span> | Intel | Reference | Description autoritaire de chaque instruction, encodage, drapeaux, exceptions, modes, MSR ; volumes 1 a 4. | https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html |
| <span style="color:#50FA7B">**ARM Architecture Reference Manual ARMv8-A**</span> | Arm | Reference | Indispensable pour AArch64 : PSTATE, registres systeme, exceptions, Load/Store, NEON, Crypto Extensions. | https://developer.arm.com/documentation/ddi0487/latest/ |
| <span style="color:#50FA7B">**Understanding the Linux Kernel**</span> | Daniel P. Bovet, Marco Cesati | Avance | Pagination, interruptions, syscalls, ordonnancement, VFS ; pour comprendre ce que fait `strace` et pourquoi. | https://www.oreilly.com/library/view/understanding-the-linux/0596005652/ |
| <span style="color:#50FA7B">**Linux Insides (en ligne)**</span> | 0xAX | Intermediaire | cours illustre et gratuit sur le noyau Linux : boot, interruptions, syscalls, memoire, processeurs. | https://0xax.gitbooks.io/linux-insides/content/ |

### 2.2 Reverse engineering et decompilation

| Livre | Auteur | Niveau | Pourquoi le lire | Lien |
|---|---|---|---|---|
| <span style="color:#8BE9FD">**Practical Reverse Engineering**</span> | Bruce Dang, Alexandre Gazet, Elias Bachaalany | Intermediaire | x86, x64, ARM, Windows kernel, drivers, malware, deobfuscation ; nombreux exemples reels. | https://www.wiley.com/en-us/Practical+Reverse+Engineering-p-9781118787311 |
| <span style="color:#8BE9FD">**Beginning Reverse Engineering**</span> | Matthew Hickey | Debutant | Introduction concrete au desassemblage, GDB, x64dbg et aux formats binaires. | https://www.apress.com/gp/book/9781484249455 |
| <span style="color:#8BE9FD">**Reverse Engineering for Beginners (gratuit)**</span> | Dennis Yurichev | Debutant -> avance | ~1000 pages libres couvrant x86, ARM, MIPS, C/C++, optimisations, crackmes, Systèmes Windows/Linux. | https://beginners.re/ |
| <span style="color:#8BE9FD">**Reversing: Secrets of Reverse Engineering**</span> | Eldad Eilam | Intermediaire | Methodologie, formats PE/ELF, anti-debugging, packing, encryption, classes C++. | https://www.wiley.com/en-us/Reversing%3A+Secrets+of+Reverse+Engineering-p-9780764557487 |
| <span style="color:#8BE9FD">**The IDA Pro Book**</span> | Chris Eagle | Avance | Reference historique mais toujours pertinente pour l'analyse interactive, les scripts IDC/IDAPython, les plugins et les signatures FLIRT. | https://www.nostarch.com/idapro3rd |
| <span style="color:#8BE9FD">**Ghidra Documentation & Course Materials**</span> | NSA / communaute | Debutant -> avance | Cours officiels PDF (Beginner/Advanced), scripting Java/Python, processeurs et decompilateur. | https://ghidra.re/courses/ ; https://ghidra-sre.org/ |
| <span style="color:#8BE9FD">**Decompiling Android (et analyse Android)**</span> | Godfrey Nolan | Intermediaire | DEX, smali, APK, reverse d'applications Android ; a completer avec la doc Frida et jadx. | https://www.apress.com/gp/book/9781430262563 |
| <span style="color:#8BE9FD">**Android Reverse Engineering (en ligne)**</span> | Communaute OWASP / Hansl | Intermediaire | Notes pratiques sur APK, DEX, native libs, anti-tamper, Frida. | https://mobile-security.gitbook.io/mobile-security-testing-guide/ |

### 2.3 Exploitation, vulnerabilites et malware

| Livre | Auteur | Niveau | Pourquoi le lire | Lien |
|---|---|---|---|---|
| <span style="color:#FF5555">**Hacking: The Art of Exploitation (2e ed.)**</span> | Jon Erickson | Debutant -> intermediaire | C, assembleur, pile, format string, shellcode, réseau, cryptanalyse, dans un environnement Linux dedie. | https://nostarch.com/hacking2.htm |
| <span style="color:#FF5555">**Practical Malware Analysis**</span> | Michael Sikorski, Andrew Honig | Intermediaire | La reference malware : VM, statique/dynamique, DLL, rootkits, packers, anti-analysis, decompression. | https://nostarch.com/malware |
| <span style="color:#FF5555">**The Shellcoder's Handbook**</span> | Chris Anley et al. | Avance | Exploitation binaire approfondie : stack, heap, format string, integer overflow, Win32, shellcode. | https://www.wiley.com/en-us/The+Shellcoder%27s+Handbook-p-9780470080238 |
| <span style="color:#FF5555">**A Guide to Kernel Exploitation**</span> | Enrico Perla, Massimiliano Oldani | Avance | Exploitation noyau Windows/Linux, privilege escalation, payloads ring 0. | https://www.elsevier.com/books/a-guide-to-kernel-exploitation/perla/978-1-59749-486-2 |
| <span style="color:#FF5555">**The Art of Software Security Assessment**</span> | Mark Dowd, John McDonald, Justin Schuh | Avance | Audit de code et de binaires, analyse de vulnerabilites, arithmetique entiere, allocations, API C. | https://www.artofsoftware.org/ |
| <span style="color:#FF5555">**Manual of Heuristic Packers / Unpacking (en ligne)**</span> | communaute reverse | Avance | Techniques d'unpacking, OEP finding, IAT reconstruction, anti-tracing. | https://guidedhacking.com/ |
| <span style="color:#FF5555">**Fuzzing Book (en ligne, gratuit)**</span> | Andreas Zeller et al. | Intermediaire | Fuzzing, couverture, mutations, symbolique, sanitizers ; cours interactif Python. | https://www.fuzzingbook.org/ |
| <span style="color:#FF5555">**OWASP Testing Guide & Cheat Sheets**</span> | OWASP | Reference | Methodologie de test web et securite applicative, checklists et remediations. | https://owasp.org/www-project-web-security-testing-guide/ |

### 2.4 Cryptographie et analyse symbolique

| Livre / ressource | Auteur | Contenu | Lien |
|---|---|---|---|
| <span style="color:#BD93F9">**Understanding Cryptography**</span> | Christof Paar, Jan Pelzl | AES, RSA, ECC, hashs, modes, attaques ; excellent equilibre theorie/pratique. | https://www.crypto-textbook.com/ |
| <span style="color:#BD93F9">**Applied Cryptography**</span> | Bruce Schneier | Panorama classique des primitives, protocoles et piges de conception. | https://www.schneier.com/books/applied-cryptography/ |
| <span style="color:#BD93F9">**Serious Cryptography**</span> | Jean-Philippe Aumasson | Cryptographie moderne, AEAD, courbes, RP, CSPRNG, attaques pratiques. | https://nostarch.com/seriouscrypto |
| <span style="color:#BD93F9">**angr Documentation & Z3 Guide**</span> | angr / Microsoft Research | Execution symbolique, solveurs SMT, contraintes bit-vector, exploration de chemins. | https://docs.angr.io/ ; https://github.com/Z3Prover/z3/blob/master/README.md |

---

## 3. <span style="color:#50FA7B">**Cours et formations en ligne**</span> (liens verifies)

| Cours / Plateforme | Organisme | Format | Contenu | Lien |
|---|---|---|---|---|
| <span style="color:#8BE9FD">**CS50: Introduction to Computer Science**</span> | Harvard / edX | Gratuit | C, memoire, algorithms, compilation, debugging : base solide avant le reverse. | https://cs50.harvard.edu/x/ |
| <span style="color:#8BE9FD">**Computer Architecture (CS:APP) & CMU 15-213**</span> | CMU | Gratuit | Cours complet avec laboratoires (`bomb lab`, `attack lab`) de reverse et d'exploitation x86-64. | https://www.cs.cmu.edu/~213/ |
| <span style="color:#8BE9FD">**Introduction to Reverse Engineering and Software Security (CS 201)**</span> | UC Santa Barbara | Gratuit | Cours universitaire dedie au reverse : ELF, GDB, attaques, defences. | https://cs.ucsb.edu/~vigna/courses/cs201/ |
| <span style="color:#8BE9FD">**MIT 6.858 Computer Systems Security**</span> | MIT OCW | Gratuit | Securite systeme, sandbox, attaques, privilege escalation, lecture de code C. | https://ocw.mit.edu/courses/6-858-computer-systems-security-fall-2014/ |
| <span style="color:#8BE9FD">**Reverse Engineering for Beginners (book + exercises)**</span> | Dennis Yurichev | Gratuit | ~1000 pages et exercices corriges, du « Hello World » au deobfuscateur. | https://beginners.re/ |
| <span style="color:#8BE9FD">**Ghidra Beginner / Advanced Course**</span> | NSA | Gratuit (PDF) | Prise en main, navigation, scripting, decompilation avancee. | https://ghidra.re/courses/ |
| <span style="color:#8BE9FD">**OpenSecurityTraining2 (OST2)**</span> | OpenSecurityTraining2 | Gratuit | Cours video + labs : Architecture 1001/2001, Software Reverse Engineering 1001, Exploits 1001, Life of a Binary, Windows Internals, Malware Analysis. | https://ost2.fyi/ |
| <span style="color:#8BE9FD">**The Art of Reverse Engineering (YouTube / ateliers)**</span> | communaute | Videos | Demos de Ghidra, x64dbg, Frida, angr ; a suivre en parallele des labs. | https://www.youtube.com/results?search_query=reverse+engineering+ghidra+tutorial |
| <span style="color:#8BE9FD">**Linux Kernel Development / Bootlin Elixir**</span> | Bootlin | Reference en ligne | Navigation dans le code source du noyau Linux par symbole et version. | https://elixir.bootlin.com/linux/latest/source |
| <span style="color:#8BE9FD">**Arch Linux Wiki — Security & Packaging**</span> | Arch Linux | Documentation | Installation, pacman, sandboxing, hardening, compilation reproducible. | https://wiki.archlinux.org/title/Security ; https://wiki.archlinux.org/title/Arch_build_system |
| <span style="color:#8BE9FD">**MITRE ATT&CK & CAR (Cyber Analytics Repository)**</span> | MITRE | Base de connaissances | Tactiques et techniques observees (T1027 obfuscation, T1055 injection, T1547 persistance), detecteurs. | https://attack.mitre.org/ ; https://car.mitre.org/ |
| <span style="color:#8BE9FD">**OWASP Mobile Application Security (MASVS/MASTG)**</span> | OWASP | Reference | Guide de test Android/iOS : stockage, crypto, JNI, anti-tamper, instrumentation. | https://mas.owasp.org/MASTG/ |

---

## 4. <span style="color:#FFB86C">**Plateformes CTF et laboratoires pratiques**</span>

> [IMPORTANT] Les CTF sont le meilleur terrain d'entraînement legal : challenges de reverse, de pwn, de crypto et de forensic avec des binaires concus pour etre analyses. Commencer par les challenges « beginner » et lire les write-ups apres avoir essaye soi-meme.

| Plateforme | Specialite | Niveau | Lien |
|---|---|---|---|
| <span style="color:#50FA7B">**picoCTF**</span> | Introduction generale (reverse, pwn, crypto, forensics) | Debutant | https://picoctf.org/ |
| <span style="color:#50FA7B">**CTFtime**</span> | Calendrier et classement de tous les CTF | Tous | https://ctftime.org/ |
| <span style="color:#50FA7B">**OverTheWire (Bandit / Narnia / Vortex / Manpage)**</span> | Linux, shell, puis exploitation binaire progressive | Debutant -> avance | https://overthewire.org/wargames/ |
| <span style="color:#50FA7B">**Crackmes.one**</span> | Crackmes (serial, keygen, unpacking, anti-debug) | Debutant -> avance | https://crackmes.one/ |
| <span style="color:#50FA7B">**Root-Me**</span> | Large catalogue : ELF, PE, Android, .NET, Java, web, forensic | Debutant -> avance | https://www.root-me.org/ |
| <span style="color:#50FA7B">**Hack The Box (Challenges / Machines)**</span> | Reverse, pwn, malware, active directory | Intermediaire | https://www.hackthebox.com/ |
| <span style="color:#50FA7B">**TryHackMe**</span> | Parcours guides pas a pas | Debutant | https://tryhackme.com/ |
| <span style="color:#50FA7B">**ROP Emporium**</span> | 8 exercices progressifs sur la ROP (x86, x64, ARM, MIPS) | Intermediaire | https://ropemporium.com/ |
| <span style="color:#50FA7B">**how2heap (shellphish)**</span> | Exploitation du tas glibc, version par version | Avance | https://github.com/shellphish/how2heap |
| <span style="color:#50FA7B">**Nightmare / IronShade (Triton)**</span> | Execution symbolique et deobfuscation | Avance | https://github.com/JonathanSalwan/Triton |
| <span style="color:#50FA7B">**MalwareBazaar / ANY.RUN / Hybrid Analysis**</span> | Echantillons de recherche et rapports de comportement (consultation, jamais d'execution locale hors VM) | Intermediaire | https://bazaar.abuse.ch/ ; https://any.run/ ; https://hybrid-analysis.com/ |
| <span style="color:#50FA7B">**Google CTF / Def Con CTF / PlaidCTF / Finland CTF archives**</span> | Challenges de haut niveau et write-ups publics | Avance | https://ctftime.org/ctfs/ |
| <span style="color:#50FA7B">**Pwn.college (ASU)**</span> | Cours + lab virtuel complet (binaire, noyau, microarchitectural) | Debutant -> expert | https://pwn.college/ |
| <span style="color:#50FA7B">**Microcorruption**</span> | Reverse d'un microcontroleur MSP430 en navigateur | Debutant | https://microcorruption.com/ |

---

## 5. <span style="color:#BD93F9">**Documentation officielle et references en ligne**</span>

| Sujet | Ressource | Lien |
|---|---|---|
| ELF (gABI + psABI) | SCO/Unix System Laboratories gABI ; x86-64 psABI | https://refspecs.linuxfoundation.org/elf/gabi4+/contents.html ; https://gitlab.com/x86-psABIs/x86-64-ABI |
| PE / COFF | Microsoft PE Format & COFF Object File Format | https://learn.microsoft.com/en-us/windows/win32/debug/pe-format |
| Mach-O | Apple Mach-O File Format Reference | https://developer.apple.com/library/archive/documentation/DeveloperTools/Conceptual/MachORuntime/ |
| Syscalls Linux | `syscall(2)`, `man 2` sur Arch, table noyau | https://man.archlinux.org/man/syscall.2 ; https://github.com/torvalds/linux/blob/master/arch/x86/entry/syscalls/syscall_64.tbl |
| Commandes GNU binutils | `readelf`, `objdump`, `nm`, `strings`, `as`, `ld` | https://sourceware.org/binutils/docs/ |
| GDB | Manual officiel GDB | https://www.gnu.org/software/gdb/documentation/ |
| radare2 / Rizin | Commandes, scripting, r2pipe | https://book.rada.re/ ; https://rizin.re/docs/ |
| Ghidra | Documentation, cours, API scripting | https://ghidra.re/ ; https://ghidra-sre.org/ |
| Frida | JavaScript API, Java/ObjC/ARM hooks | https://frida.re/docs/home/ |
| angr / Capstone / Unicorn / Keystone | Documentation officielle | https://docs.angr.io/ ; https://www.capstone-engine.org/documentation.html ; https://www.unicorn-engine.org/docs/ |
| pwntools | Tutoriels et API Python | https://docs.pwntools.com/en/stable/ |
| YARA / Sigma / Volatility 3 | Detection et forensique memoire | https://yara.readthedocs.io/ ; https://sigmahq.io/ ; https://volatility3.readthedocs.io/ |
| QEMU / libvirt | Emulation, snapshots, reseau isole | https://www.qemu.org/docs/master/ ; https://libvirt.org/docs.html |
| Arch Linux | Wiki, manpages en ligne, AUR | https://wiki.archlinux.org/ ; https://man.archlinux.org/ ; https://aur.archlinux.org/ |
| glibc malloc | Malloc internals / Malloc Des-Maleficarum / Safe-Linking | https://sourceware.org/glibc/wiki/MallocInternals ; https://google.github.io/security-research/pocs/linux/heapoverflow-2018-01/ |
| MITRE ATT&CK | Matrice tactics/techniques | https://attack.mitre.org/matrices/enterprise/linux/ ; https://attack.mitre.org/matrices/enterprise/windows/ |

---

## 6. <span style="color:#FF5555">**Cadre legal, ethique et responsabilite**</span>

| Principe | Detail |
|---|---|
| <span style="color:#50FA7B">**Autorisation ecrite**</span> | Le reverse d'un logiciel tiers, le contournement de DRM/licence et le test d'un systeme distant exigent une autorisation explicite du detenteur des droits ou du proprietaire du systeme (contrat, périmètre, dates). |
| <span style="color:#50FA7B">**Droit applicable**</span> | En France et dans l'UE, la directive 2009/24/CE autorise l'observation, l'étude et le test d'un programme pour interopérabilité ou sécurité dans des limites précises ; aux États-Unis, le DMCA §1201 restreint le contournement des mesures techniques. La législation varie : vérifiez toujours le droit local. |
| <span style="color:#50FA7B">**Logiciel libre et recherche**</span> | Les projets open-source (GPL, MIT, Apache, BSD) autorisent l'étude du code et du binaire selon leur licence ; respectez les obligations d'attribution et de partage. |
| <span style="color:#50FA7B">**Lab isole**</span> | Les echantillons suspects ne sont jamais executes sur une machine de travail : VM jetable, snapshot, reseau isole, aucune donnee personnelle, aucune authentification. |
| <span style="color:#50FA7B">**Divulgation responsable**</span> | En cas de vulnerabilite decouverte dans un produit tiers : contacter le editeur (security.txt, CVE), accorder un delai raisonnable, publier un rapport sans PoC destructeur avant correctif. |
| <span style="color:#50FA7B">**Documentation et integrite**</span> | Consigner les hypotheses, les commandes et les preuves ; ne pas presenter une supposition comme une certitude ; citer les sources et les outils avec leurs versions. |

> [ATTENTION] Le but de ce document est la **comprehension, la defense, l'audit autorise et la recherche**. Les exemples d'exploitation et d'anti-analysis sont fournis pour comprendre les mecanismes et les mitiger, jamais pour causer un dommage.

---

## 7. <span style="color:#8BE9FD">**Constituer sa bibliotheque de laboratoire (checklist)**</span>

```bash
# Repertoire de travail type pour chaque analyse
mkdir -p ~/labs/{readme,snippets,scripts,ctf,malware_lab,tools,notes}
cd ~/labs

# Modele de fiche d'analyse (a dupliquer par cible)
cat > notes/TEMPLATE.md <<'EOF'
# Analyse : <nom du binaire>
- Date :
- Source / autorisation :
- SHA-256 :
- Taille / format / architecture :
- Protections (checksec) :
- Systeme / outils / versions :
- Hypotheses initiales :
- Commandes et observations :
- Fonctions clefs (adresse, role, pseudocode) :
- IOC (hashs, chemins, domaines, IP, mutex) :
- Conclusion :
- Limites / points non verifies :
EOF

# Archiver les outils et versions pour la reproductibilite
pacman -Qqe > ~/labs/notes/pkglist.txt
pip freeze > ~/labs/notes/requirements.txt
```

### Habitudes qui font la difference

- <span style="color:#50FA7B">**Journal en temps reel**</span> : noter chaque commande et chaque resultat inattendu dans un fichier horodate ; les fausses pistes sont une partie essentielle du raisonnement.
- <span style="color:#50FA7B">**Un binaire = un dossier**</span> : original intouchable + hash, copie de travail, traces, dumps, scripts, rapport.
- <span style="color:#50FA7B">**Croiser statique et dynamique**</span> : une hypothese issue du desassemblage doit etre confirmee a l'execution (et inversement).
- <span style="color:#50FA7B">**Comparer les compilateurs**</span> : compiler soi-meme le meme code source est le meilleur moyen d'apprendre a reconnaitre les idiomes de GCC, Clang, MSVC, Go et Rust.
- <span style="color:#50FA7B">**Revoir les fondamentaux**</span> : la plupart des blocages viennent d'une mauvaise comprehension de l'ABI, des types (signe/non-signe, 32/64 bits), de l'endianness ou de l'alignement de la pile.
"""
