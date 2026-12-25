# -*- coding: utf-8 -*-
"""Assemblage du README REVERSE_ENGINEERING (> 7000 lignes, francais, sans stickers)."""

import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from common import c, note
from render_helpers import colorize, colorize_block, h, slugify, CATEGORY_META, DEFAULT_META

import data_terms_1
import data_terms_2
import data_terms_3
import data_asm
import data_arm
import data_tools
import data_languages
import data_syscalls

import content_arch
import content_formats
import content_method
import content_exploit
import content_resources

OUT = r"C:\Users\abd73\Desktop\RVS_ENG\README.md"

TERMS = data_terms_1.TERMS_1 + data_terms_2.TERMS_2 + data_terms_3.TERMS_3
X86 = data_asm.X86_INS
ARM64 = data_arm.ARM64_INS
TOOLS = data_tools.TOOLS
LANGS = data_languages.LANGUAGES


def promote_headings(text, delta=2):
    """Decale les titres Markdown d'un bloc inclus sans toucher aux blocs de code."""
    in_code = False
    out = []
    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            in_code = not in_code
            out.append(line)
            continue
        if not in_code and line.startswith("#"):
            out.append("#" * delta + line)
        else:
            out.append(line)
    return "\n".join(out)


def code(lang, body):
    return "```" + lang + "\n" + body.rstrip() + "\n```\n"


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        cleaned = [str(x).replace("|", "\\|").replace("\n", " ") for x in row]
        out.append("| " + " | ".join(cleaned) + " |")
    return "\n".join(out) + "\n"


def build_header(sections):
    L = []
    L.append("# " + c("REVERSE_ENGINEERING", "vert") + "\n")
    L.append("> " + c("Auteur", "orange") + " : **hackers tchad**  ")
    L.append("> " + c("Langue", "cyan") + " : Francais  ")
    L.append("> " + c("Plateforme de laboratoire", "orange") + " : **Arch Linux** (x86-64, AArch64, multi-architectures par emulation)  ")
    L.append("> " + c("Objet", "violet") + " : Guide complet, progressif et de niveau professionnel pour apprendre la reverse engineering depuis les fondamentaux jusqu'a l'analyse avancee de binaires, de protocoles, de firmware et de logiciels.\n")
    L.append("---\n")
    L.append("## " + c("Avertissement et cadre d'utilisation", "rose") + "\n")
    L.append("> [" + c("LEGAL", "rose") + "] Ce document est un support de **formation, de recherche defensive, d'audit autorise et d'entranement CTF**. L'analyse de logiciels tiers, le contournement de protections techniques et les tests de vulnerabilites ne sont autorises que sur vos propres systemes, en laboratoire isole, ou avec une autorisation ecrite explicite du detenteur des droits. Respectez le droit applicable dans votre juridiction.\n")
    L.append("> [" + c("SECURITE", "rouge") + "] Aucun echantillon inconnu ou suspect ne doit etre execute sur une machine de travail : utilisez une **VM isolee** (QEMU/KVM + libvirt, reseau isole, snapshot propre, aucun partage de dossier). La theorie presentee ici sert a **comprendre et defendre**, jamais a nuire.\n")
    L.append("---\n")
    L.append("## " + c("Comment lire ce document", "cyan") + "\n")
    L.append("Ce guide suit un ordre logique : d'abord preparer une machine **Arch Linux** fiable, puis maitriser les **langages** et les **outils**, connaitre les **commandes** et les **formats**, disposer d'une **reference d'instructions** et de **syscalls**, enrichir son **vocabulaire**, et enfin appliquer une **methodologie** pas a pas avec des cas pratiques et des **ressources** verifyes.\n")
    L.append(table(
        ["Couleur", "Famille de mots importants", "Exemples"],
        [
            [c("Rouge", "rouge"), "Securite, vulnerabilites, protections, signaux, anti-analysis", "ASLR, NX, canary, ROP, SIGSEGV, exploitation, ptrace"],
            [c("Vert", "vert"), "Methodes, analyse, ABI, systeme et validation", "reverse engineering, decompilation, syscall, PIE, fuzzing"],
            [c("Cyan", "cyan"), "Formats, structures, memoire, registres, donnees", "ELF, PE, GOT, PLT, pile, tas, registre, endianness"],
            [c("Orange", "orange"), "Outils, commandes, compilation, Arch Linux", "Arch Linux, pacman, Ghidra, GDB, readelf, Frida, QEMU"],
            [c("Violet", "violet"), "Cryptographie, langages, compilation et types", "AES, SHA-256, XOR, Rust, C++, bytecode, vtable"],
            [c("Rose", "rose"), "Cadre legal, CTF, laboratoire et souverainete", "autorisation, legal, ethique, CTF, VM, IOC"],
        ],
    ))
    L.append("> [" + c("CONVENTION", "cyan") + "] Les blocs de code sont ecrits en **bash**, **c**, **nasm**, **asm**, **python**, **javascript**, **yara** ou **ini** pour pouvoir etre recopies tels quels dans un laboratoire. Les adresses sont en hexadécimal (`0x...`), les offsets en octets, et les tailles en bits sauf mention contraire.\n")
    L.append("---\n")
    L.append("## " + c("Sommaire", "orange") + "\n")
    for num, title, _ in sections:
        L.append(f"- [{c(num, 'orange')}. {colorize(title)}](#{slugify(num + '. ' + title)})")
    L.append("")
    return "\n".join(L)


def render_arch():
    L = [h(2, "1. Environnement Arch Linux : installation, pacman et laboratoire", colored=True)]
    L.append("> [" + c("OBJECTIF", "vert") + "] Construire une plateforme **Arch Linux** propre, reproducible et securisee, capable de compiler, desassembler, deboguer, emuler et isoler des binaires de toute architecture.\n")
    L.append(promote_headings(colorize_block(content_arch.ARCH_CONTENT), 2))
    return "\n".join(L)


def render_languages():
    L = [h(2, "2. Langages de programmation : comprendre ce qui produit le binaire", colored=True)]
    L.append("Un reverse efficace commence par la connaissance de la **source probable** : chaque langage laisse des empreintes caracteristiques (runtime, sections, noms de symboles, conventions, structures de donnees). Savoir reconnaitre ces traces permet de choisir le bon decompilateur et d'eviter des heures d'analyse inutiles.\n")
    L.append("### " + c("2.1 Tableau comparatif rapide", "cyan") + "\n")
    L.append(table(
        ["Famille", "Runtime", "Empreinte dominante", "Outil de decompilation principal"],
        [
            ["C / C++", "libc / libstdc++", "__libc_start_main, _Z..., vtables, PLT/GOT", "Ghidra, Hex-Rays, Binary Ninja"],
            ["Rust", "std (souvent statique)", "hash de symboles, core::panicking::panic", "Ghidra + ABI Rust, nm, strings"],
            ["Go", "runtime Go + GC", ".gopclntab, runtime.morestack, main.main", "Ghidra Go loader, go tool objdump"],
            ["Zig", "libc optionnelle", "binaire statique, panic std.debug", "Ghidra, objdump"],
            ["Python", "CPython / PyInstaller", ".pyc, libpython, PYZ-00.pyz, MEI", "python -m dis, pycdc, pyinstxtractor"],
            ["Java / Kotlin", "JVM", "CAFEBABE, constant pool, kotlin.*", "javap, CFR, jadx, Procyon"],
            ["C# / .NET", "CLR / Mono", "mscoree.dll, #Strings, CIL", "ilspycmd, ILSpy, dnSpy"],
            ["JavaScript / TS", "V8 / Node", "bundles minifies, eval, .jsc", "devtools, beautifier, Frida"],
            ["Swift / ObjC", "runtime Swift / ObjC", "$s..., __objc_selrefs, objc_msgSend", "swift-demangle, class-dump, Frida"],
            ["Delphi / Pascal", "RTL Delphi", "chaines prefixees, TObject, RTTI", "IDR, Ghidra, x64dbg"],
            ["WebAssembly", "VM WASM", "\\0asm, sections, memoire lineaire", "wasm2wat, wasm-objdump"],
            ["Solidity / EVM", "EVM", "PUSH, SLOAD, SSTORE, selector 4 octets", "solc --asm, cast disassemble"],
        ],
    ))
    L.append("### " + c("2.2 Fiches detaillees par langage", "violet") + "\n")
    for idx, (lang, modele, comp, sig, pts, outils, cmd, exo) in enumerate(LANGS, 1):
        color = "violet"
        L.append(f"#### {idx}. {c(lang, color)}\n")
        L.append(f"- {c('Modele', 'cyan')} : {colorize(modele)}")
        L.append(f"- {c('Compilateur / runtime sur Arch', 'orange')} : {colorize(comp)}")
        L.append(f"- {c('Signature binaire', 'rouge')} : {colorize(sig)}")
        L.append(f"- {c('Points de reverse', 'vert')} : {colorize(pts)}")
        L.append(f"- {c('Outils associes', 'orange')} : {colorize(outils)}")
        L.append(f"- {c('Commande de laboratoire', 'orange')} :")
        L.append(code("bash", cmd))
        L.append(f"- {c('Exercice guide', 'rose')} : {colorize(exo)}\n")
    return "\n".join(L)


def render_tools():
    L = [h(2, "3. Applications et outils : catalogue complet pour Arch Linux", colored=True)]
    L.append("Chaque outil occupe une place precise dans la chaine d'analyse. Le vocabulaire des **commandes** ci-dessous est volontairement concret : il s'agit de sequences utilisables immediatement dans un laboratoire **Arch Linux**.\n")
    L.append("### " + c("3.1 Carte des outils par phase d'analyse", "vert") + "\n")
    by_cat = defaultdict(list)
    for t in TOOLS:
        by_cat[t[1]].append(t[0])
    rows = [[c(cat, "orange"), ", ".join(names)] for cat, names in sorted(by_cat.items())]
    L.append(table(["Categorie", "Outils"], rows))
    L.append("### " + c("3.2 Fiches outils detaillees", "orange") + "\n")
    for idx, (name, cat, pkg, role, cmds, workflow, astuce, lien) in enumerate(TOOLS, 1):
        L.append(f"#### {idx}. {c(name, 'orange')} — {colorize(cat)}\n")
        L.append(f"- {c('Categorie', 'cyan')} : {colorize(cat)}")
        L.append(f"- {c('Paquet / installation Arch', 'orange')} : {colorize(pkg)}")
        L.append(f"- {c('Role', 'vert')} : {colorize(role)}")
        L.append(f"- {c('Commandes essentielles', 'orange')} :")
        L.append(code("bash", cmds))
        L.append(f"- {c('Workflow recommande', 'vert')} : {colorize(workflow)}")
        L.append(f"- {c("Astuce d'analyse", 'jaune')} : {colorize(astuce)}")
        L.append(f"- {c('Documentation', 'cyan')} : {lien}\n")
    return "\n".join(L)


ARCH_COMMANDS = [
    ("Systeme et identite", "uname -a ; cat /etc/os-release ; hostnamectl ; lscpu ; free -h ; lsblk -f ; df -hT", "Connaitre la version du noyau, l'architecture, la RAM, les disques et les systemes de fichiers du lab."),
    ("Gestion des paquets", "sudo pacman -Syu ; pacman -Ss <mot> ; pacman -Qi <paquet> ; pacman -Ql <paquet> ; pacman -Qo /usr/bin/gdb ; sudo pacman -Rns <paquet>", "Installer la toolchain, verifier l'origine d'un binaire systeme et maintenir l'environnement a jour."),
    ("Integrite des paquets", "sudo pacman -Qkk ; sudo pacman -Qkk | grep -v ': 0 altered files' ; find /usr /etc /boot -type f -mmin -60", "Detecter un fichier systeme modifie apres une analyse de malware en lab."),
    ("AUR (yay / paru)", "yay -Ss <outil> ; yay -S ghidra checksec binwalk ; makepkg -si ; pkgver()", "Installer Ghidra, checksec, afl++, pwndbg ; toujours lire le PKGBUILD avant execution."),
    ("Compilation C/C++", "gcc -O0 -g -no-pie -fno-stack-protector -z norelro -o lab lab.c ; gcc -O2 -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=3 -Wl,-z,relro,-z,now -o secure lab.c ; clang -S -masm=intel lab.c", "Produire des binaires de reference avec des profils de protection differents."),
    ("Assemblage", "nasm -f elf64 lab.asm -o lab.o ; ld lab.o -o lab ; gcc -nostdlib lab.o -o lab ; as lab.s -o lab.o ; objdump -d -M intel lab", "Ecrire des shellcodes, des crackmes et des programmes ELF minimaux."),
    ("Inspection statique", "file -k prog ; readelf -hW -lW -SW -dW -rW prog ; objdump -d -M intel prog ; nm -C prog ; strings -a -t x prog ; xxd -l 256 prog ; checksec --file=prog", "Premiere passe obligatoire : format, architecture, protections, symboles, chaines, en-tetes."),
    ("Debogage", "gdb -q prog ; b main ; run ; stepi ; nexti ; info registers ; x/20gx $rsp ; x/s $rdi ; bt ; info proc mappings ; attach PID ; coredumpctl debug", "Valider une hypothese a l'execution, inspecter la pile, les registres et les crashes."),
    ("Traces systeme/C", "strace -f -tt -s 256 -e trace=%file,%network,%process -o tr.log ./prog ; ltrace -f -C -s 200 ./prog ; LD_DEBUG=bindings ./prog", "Observer syscalls, appels libc et resolution dynamique sans modifier le binaire."),
    ("Processus et memoire", "ps -ef ; pstree -p ; top ; htop ; pmap -x PID ; cat /proc/PID/maps ; cat /proc/PID/status ; lsof -p PID ; ss -tulpn", "Cartographier un processus vivant : fichiers ouverts, threads, mappings, sockets."),
    ("Reseau", "ip a ; ip r ; ss -tulpn ; tcpdump -i any -n -s 0 -w cap.pcap ; tshark -r cap.pcap -Y 'http.request' ; dig +short domaine ; socat - TCP:127.0.0.1:4444", "Observer les communications d'un programme dans un laboratoire isole."),
    ("Systemd / journaux", "systemctl status svc ; systemctl enable --now svc ; journalctl -f -u svc ; journalctl -k -f ; dmesg -T ; systemd-analyze security svc ; coredumpctl list", "Lancer des services de test isoles et consulter les journaux noyau/applicatifs."),
    ("Isolation / sandbox", "firejail --net=none --private ./prog ; bwrap --unshare-all --ro-bind /usr /usr --proc /proc ./prog ; virsh snapshot-revert vm clean", "Premier niveau de confinement ; une VM QEMU reste necessaire pour un echantillon actif."),
    ("Virtualisation QEMU/libvirt", "virsh list --all ; virsh net-list ; virsh snapshot-create-as vm clean ; virsh snapshot-revert vm clean ; qemu-x86_64 ./prog ; qemu-arm -L ./ ./prog", "Emuler d'autres architectures et reinitialiser une VM de malware apres chaque test."),
    ("Fichiers et texte", "rg -n 'motif' . ; grep -aR 'http' dump.bin ; find / -type f -mmin -30 ; awk '{print $1}' log ; sed -n '10,20p' f ; xargs -0 ; sha256sum prog ; stat prog", "Filtrer des traces, calculer des empreintes, manipuler de gros volumes de notes et de logs."),
    ("Python / venv", "python -m venv ~/rvs-venv ; source ~/rvs-venv/bin/activate ; pip install pwntools capstone angr z3-solver lief ; pip freeze > requirements.txt", "Isoler les outils Python et rendre l'environnement reproductible."),
    ("Signature / detection", "yara regles.yar echantillon ; vol -f mem.raw linux.psscan ; difflib / diffoscope a.bin b.bin ; binwalk -E firmware.bin", "Classifier un echantillon, analyser un dump RAM et comparer deux versions d'un binaire."),
    ("Parametres noyau (lab)", "cat /proc/sys/kernel/randomize_va_space ; cat /proc/sys/kernel/yama/ptrace_scope ; ulimit -c unlimited ; sudo sysctl kernel.perf_event_paranoid=-1", "Connaitre ou ajuster temporairement ASLR, ptrace, core dumps et perf en laboratoire uniquement."),
]


def render_commands():
    L = [h(2, "4. Commandes Arch Linux : reference pratique commentee", colored=True)]
    L.append("Cette section rassemble les **commandes** essentielles du laboratoire, classees par usage, avec leur **maniere d'utilisation** et le contexte dans lequel elles interviennent dans une analyse.\n")
    L.append("> [" + c("METHODE", "vert") + "] Ne memorisez pas les options par coeur : comprenez ce que chaque commutateur change (-a pour toutes les sections, -t x pour afficher l'offset hexadécimal, -M intel pour la syntaxe Intel, -f pour suivre les fils de execution, -e pour filtrer les evenements).\n")
    for idx, (theme, cmds, usage) in enumerate(ARCH_COMMANDS, 1):
        L.append(f"### {idx}. {c(theme, 'orange')}\n")
        L.append(code("bash", cmds))
        L.append(f"- {c('Utilisation en reverse', 'vert')} : {colorize(usage)}\n")
    return "\n".join(L)


X86_REGS = [
    ("RAX", "64 bits", "Accumulateur ; retour de fonction ; numero de syscall ; dividende implicite (DIV/MUL)", "Caller-saved"),
    ("RBX", "64 bits", "Registre general ; souvent pointeur de contexte / callee-saved", "Callee-saved"),
    ("RCX", "64 bits", "4e argument SysV ; compteur REP/LOOP ; detruit par SYSCALL (contient RIP retour)", "Caller-saved"),
    ("RDX", "64 bits", "3e argument SysV ; partie haute du produit / reste de division", "Caller-saved"),
    ("RSI", "64 bits", "2e argument SysV ; pointeur source des instructions de chaine (MOVSB/LODSB)", "Caller-saved"),
    ("RDI", "64 bits", "1er argument SysV ; pointeur destination des instructions de chaine (STOSB/SCASB)", "Caller-saved"),
    ("RBP", "64 bits", "Frame Pointer (base du cadre de pile) ; parfois registre general avec -fomit-frame-pointer", "Callee-saved"),
    ("RSP", "64 bits", "Stack Pointer : pointe le sommet de la pile ; aligne sur 16 octets avant CALL", "Callee-saved"),
    ("R8-R9", "64 bits", "5e et 6e arguments SysV (R9 aussi 6e argument)", "Caller-saved"),
    ("R10", "64 bits", "4e argument de syscall (remplace RCX) ; temporaire", "Caller-saved"),
    ("R11", "64 bits", "Detruit par SYSCALL (sauvegarde RFLAGS) ; temporaire", "Caller-saved"),
    ("R12-R15", "64 bits", "Registres generaux supplementaires (variables locales longues)", "Callee-saved"),
    ("RIP", "64 bits", "Instruction Pointer : adresse de la prochaine instruction ; modifiable par JMP/CALL/RET", "Special"),
    ("RFLAGS", "64 bits", "Drapeaux : CF, PF, AF, ZF, SF, TF, IF, DF, OF, ... (EFLAGS 32 bits, FLAGS 16 bits)", "Special"),
    ("XMM0-XMM15", "128 bits", "Arguments flottants (SysV : XMM0-XMM7 ; Win64 : XMM0-XMM3), SSE/SSE2", "XMM6-XMM15 callee-saved Win64"),
    ("YMM0-YMM15", "256 bits", "Partie haute des registres AVX/AVX2", "Selon ABI"),
    ("ZMM0-ZMM31", "512 bits", "Registres AVX-512 avec masques k0-k7 (EVEX)", "k0-k7"),
    ("FS / GS", "16 bits", "Selecteurs de segment ; FS.base = TLS/canary (Linux x86-64), GS.base = TEB (Windows x64)", "Systeme"),
    ("CR0-CR4", "64 bits", "Registres de controle (PE, PG, WP, PAE, SMEP, SMAP) — ring 0", "Privilégie"),
    ("DR0-DR7", "64 bits", "Registres de debug : adresses de breakpoints materiels (DR0-DR3), DR6 status, DR7 controle", "Privilégie"),
]


def render_formats():
    L = [h(2, "5. Formats binaires, ABI, memoire et protections", colored=True)]
    L.append("> [" + c("OBJECTIF", "vert") + "] Savoir lire un **ELF**, un **PE** ou un **Mach-O** octet par octet : comprendre comment le chargeur mappe les segments, comment les symboles et les relocations sont resolus, quelles sont les **protections** modernes et comment representer les donnees (ASCII, UTF-16LE, hexdump, endianness).\n")
    L.append(promote_headings(colorize_block(content_formats.FORMATS_CONTENT), 1))
    return "\n".join(L)


def render_registers():
    L = [h(2, "6. Registres, drapeaux et encodage des instructions", colored=True)]
    L.append("### " + c("6.1 Registres generaux x86-64 (System V AMD64)", "cyan") + "\n")
    L.append(table(["Registre", "Taille", "Role principal", "Preservation ABI"], X86_REGS))
    L.append("Sous-registres : `EAX/EBX/ECX/EDX` = 32 bits bas, `AX/BX/CX/DX` = 16 bits, `AL/AH/BL/BH/CL/CH/DL/DH` = 8 bits. Une ecriture dans un registre 32 bits **zero-extend** les 32 bits hauts en 64 bits ; une ecriture 8/16 bits preserve les bits superieurs.\n")
    L.append("### " + c("6.2 Drapeaux RFLAGS (bits importants)", "rouge") + "\n")
    L.append(table(
        ["Bit", "Nom", "Signification", "Ou l'observer"],
        [
            ["0", "CF", "Carry Flag : retenue (addition) ou emprunt (soustraction) ; non signe", "JB/JAE, ADC/SBB, RCL/RCR"],
            ["2", "PF", "Parity Flag : parite paire du octet de poids faible", "JP/JNP"],
            ["4", "AF", "Auxiliary Carry : retenue du bit 3 vers le bit 4 (BCD)", "DAA/DAS/AAA/AAS"],
            ["6", "ZF", "Zero Flag : resultat nul", "JE/JNE, JZ/JNZ"],
            ["7", "SF", "Sign Flag : bit de poids fort du resultat", "JS/JNS, JL/JGE"],
            ["8", "TF", "Trap Flag : single-step (unused en production ; anti-debug)", "PUSHFQ/POPFQ"],
            ["9", "IF", "Interrupt Flag : autorise les interruptions masquables", "STI/CLI (ring 0)"],
            ["10", "DF", "Direction Flag : sens des instructions de chaine", "CLD/STD, REP MOVS/STOS"],
            ["11", "OF", "Overflow Flag : debordement en complement a deux (signe)", "JO/JNO"],
        ],
    ))
    L.append("> [" + c("IMPORTANT", "rouge") + "] `CMP a, b` calcule `a - b` : pour une comparaison **non signee**, `JB` signifie `a < b` ; pour une comparaison **signee**, `JL` signifie `a < b`. `TEST reg, reg` equivaut a `CMP reg, 0` et positionne ZF/SF/PF.\n")
    L.append("### " + c("6.3 Encodage x86-64 (decoder les octets a la main)", "cyan") + "\n")
    L.append("```text\n[ Prefixes LEGACY (F0 LOCK, F2 REPNE, F3 REP, 2E/36/3E/26/64/65 segment) ]\n[ REX (0x40..0x4F) : W=bit3 (64 bits), R=bit2, X=bit1, B=bit0 ]\n[ Opcode (1 octet, ou 0x0F + 1-2 octets) ]\n[ ModRM (mod:2 | reg:3 | rm:3) ]\n[ SIB (scale:2 | index:3 | base:3) si mod RM = 100 ]\n[ Deplacement (8/16/32 bits) ]\n[ Immediat (8/16/32 bits) ]\n```\n")
    L.append("- `REX.W` (0x48) force une operation 64 bits : `48 89 D8` = `mov rax, rbx`.")
    L.append("- `0x0F 1F 40 00` = NOP multi-octets ; `0xCC` = INT3 ; `0x90` = NOP ; `0x0F 0B` = UD2 ; `0xF3 0x0F 0x1E 0xFA` = ENDBR64.")
    L.append("- En mode 64 bits, `ModRM.mod = 00` avec `rm = 101` designe une adresse **RIP-relative** (`disp32`), base de tout code PIE : `adresse_cible = RIP_instruction + taille_instruction + disp32`.")
    L.append("- Les immediats 32 bits signes sont signe-etendus vers 64 bits ; un immediat 64 bits complet exige `MOVABS` (`48 B8 + imm64`).\n")
    return "\n".join(L)


INS_ADVICE = {
    "Transfert": "Verifier la largeur (byte/word/dword/qword) et l'extension du signe (MOVSX) ou a zeros (MOVZX) pour deduire le type C.",
    "Adresse": "Calculer la cible exacte : RIP-relative en PIE, ou `base + index*scale + disp` pour un acces tableau/structure.",
    "Pile": "Suivre l'equilibre de RSP : un prologue `push rbp; mov rbp,rsp; sub rsp,N` doit etre compense par `leave; ret`.",
    "Arithmetique": "Distinguer CF (non signe) et OF (signe) ; verifier les operations multi-precision (ADC/SBB) et les debordements.",
    "Comparaison": "Noter l'ordre des operandes de CMP et la condition de saut qui suit (signee vs non signee).",
    "Logique": "XOR reg,reg = zero ; OR al,0x20 = minuscule ASCII ; AND = masque ou alignement.",
    "Deplacement": "SHL/SAL = multiplication par 2^n ; SHR = division non signee ; SAR = division signee.",
    "Rotation": "Repérer ROL/ROR dans les hashs (FNV/CRC/SHA) et les obfuscations rotate-XOR.",
    "Bit": "BT/BTS/BTR/BTC testent un bit dans CF ; TZCNT/LZCNT/POPCNT trahissent des calculs sur masques ou cryptographie.",
    "Saut": "Reconstruire le CFG ; un saut indirect (`jmp rax`, `jmp [mem]`) signale une jump table, une vtable ou un obfuscateur.",
    "Saut conditionnel": "Associer la condition au drapeau et a l'instruction qui l'a positionne (CMP/TEST/ADDS/SUBS).",
    "Appel": "Verifier la convention d'appel (SysV/Win64) et distinguer appel direct, PLT (`call [rip+...]`) et vtable (`call [rax+off]`).",
    "Boucle": "Motif de parcours ; le compilateur prefere generalement `dec/jnz` a LOOP.",
    "Systeme": "Numero dans RAX (ou X8 sur ARM64) ; arguments RDI,RSI,RDX,R10,R8,R9 ; RCX et R11 detruits apres SYSCALL.",
    "Exception": "INT3 = 0xCC (breakpoint logiciel), UD2 = #UD (souvent __builtin_unreachable ou anti-debug).",
    "Drapeaux": "CLD est la norme ABI ; STD non restauree provoque des copies de chaine inverses et des bugs subtils.",
    "Chaine": "Repérer `repne scasb` (strlen), `rep movsq` (memcpy), `rep stosq` (memset/zero-init), `repe cmpsb` (memcmp).",
    "Conditionnel": "CMOVcc/SETcc evitent les branchements : le CFG parait plus lineaire, l'analyse doit lire les conditionnels.",
    "Extension": "CDQE/CQO/CWDE/CDQ prepares les divisions et conversions d'index 32 -> 64 bits.",
    "SIMD": "Operations vectorielles sur XMM/YMM/ZMM : memcpy optimise, hashs vectorises, chiffrement, traitement d'images.",
    "Crypto": "AES-NI, SHA-NI, RDRAND/RDSEED : identification immediate de primitives cryptographiques ou de generation d'entropie.",
    "Prefixe": "LOCK = atomicite (synchronisation) ; REP = repetition ; VEX/EVEX = AVX/AVX-512/BMI.",
    "Memoire": "MFENCE/LFENCE/SFENCE = barrières (Spectre, ordre des acces) ; SWAPGS = entree noyau Linux.",
    "Systeme/Special": "Instructions privilegiees : leur presence en ring 3 provoque #GP ; typiques de rootkits, bootloaders ou hyperviseurs.",
}


def render_x86():
    L = [h(2, "7. Reference complete des instructions x86-64", colored=True)]
    L.append(f"Catalogue de **{len(X86)}** entrees : mnemonique, categorie, syntaxe Intel, operation semantique, drapeaux modifies, exemple et conseils de lecture en reverse. La syntaxe utilisee est celle de **NASM / Intel** (`dst, src`).\n")
    L.append("### " + c("7.1 Index par categorie", "cyan") + "\n")
    by_cat = defaultdict(list)
    for ins in X86:
        by_cat[ins[1]].append(ins[0])
    L.append(table(["Categorie", "Instructions"], [[c(k, "orange"), ", ".join(v)] for k, v in sorted(by_cat.items())]))
    L.append("### " + c("7.2 Fiches d'instructions", "violet") + "\n")
    for idx, (mn, cat, syntax, op, flags, ex, notes) in enumerate(X86, 1):
        advice = INS_ADVICE.get(cat, "Verifier l'effet sur les drapeaux et la largeur des operandes dans le desassemblage.")
        L.append(f"#### {idx}. {c(mn, 'orange')} — {colorize(cat)}\n")
        L.append(f"- {c('Categorie', 'cyan')} : {colorize(cat)}")
        L.append(f"- {c('Syntaxe', 'violet')} : `{syntax}`")
        L.append(f"- {c('Operation', 'vert')} : {colorize(op)}")
        L.append(f"- {c('Drapeaux', 'rouge')} : {colorize(flags)}")
        L.append(f"- {c('Exemple', 'orange')} : `{ex}`")
        L.append(f"- {c("Notes d'analyse", 'cyan')} : {colorize(notes)}")
        L.append(f"- {c('A surveiller en reverse', 'rose')} : {colorize(advice)}\n")
    return "\n".join(L)


def render_arm():
    L = [h(2, "8. Reference AArch64 (ARM64) : instructions, registres et directives", colored=True)]
    L.append("AArch64 est une architecture **load/store** (RISC) : seules les instructions `LDR`/`STR` (et leurs variantes vectorielles/paires) accedent a la memoire. Les operations arithmetiques ne modifient pas les drapeaux sauf suffixe `S` (`ADDS`, `SUBS`, `ANDS`).\n")
    L.append("### " + c("8.1 Registres AArch64 (AAPCS64)", "cyan") + "\n")
    L.append(table(["Registre", "Taille", "Role", " Preservation"], data_arm.ARM64_REGISTERS))
    L.append("> [" + c("IMPORTANT", "rouge") + "] Sur ARM64, le drapeau `C` de `PSTATE` vaut **1 lorsqu'il n'y a pas d'emprunt** (l'inverse de CF sur x86 pour la soustraction). `CMP x0, #10 ; B.CS` signifie `x0 >= 10` non signe. `SDIV`/`UDIV` par zero retournent 0 au lieu de lever une exception.\n")
    L.append("### " + c("8.2 Fiches d'instructions AArch64", "violet") + "\n")
    for idx, (mn, cat, syntax, op, ex, notes) in enumerate(ARM64, 1):
        L.append(f"#### {idx}. {c(mn, 'orange')} — {colorize(cat)}\n")
        L.append(f"- {c('Categorie', 'cyan')} : {colorize(cat)}")
        L.append(f"- {c('Syntaxe', 'violet')} : `{syntax}`")
        L.append(f"- {c('Operation', 'vert')} : {colorize(op)}")
        L.append(f"- {c('Exemple', 'orange')} : `{ex}`")
        L.append(f"- {c("Notes d'analyse", 'cyan')} : {colorize(notes)}\n")
    L.append("### " + c("8.3 Directives assembleur NASM / GAS", "orange") + "\n")
    for idx, (directive, dialect, desc, ex) in enumerate(data_arm.ASM_DIRECTIVES, 1):
        L.append(f"#### {idx}. {c(directive, 'orange')} ({dialect})\n")
        L.append(f"- {c('Role', 'vert')} : {colorize(desc)}")
        L.append(f"- {c('Exemple', 'cyan')} : `{ex}`\n")
    return "\n".join(L)


def render_syscalls():
    L = [h(2, "9. Table complete des appels systeme Linux (x86-64 et AArch64)", colored=True)]
    L.append("Un **syscall** est la frontiere controlee entre l'espace utilisateur (ring 3 / EL0) et le noyau (ring 0 / EL1). En reverse, lire les numeros de syscalls et leurs arguments permet de reconstituer l'intention d'un programme sans meme disposer de ses symboles.\n")
    L.append(table(
        ["Architecture", "Instruction", "Numero", "Arguments", "Retour", "Registres detruits"],
        [
            ["x86-64 (Linux)", "`syscall`", "`RAX`", "`RDI, RSI, RDX, R10, R8, R9`", "`RAX` (negatif = -errno)", "`RCX`, `R11`"],
            ["AArch64 (Linux)", "`SVC #0`", "`X8`", "`X0, X1, X2, X3, X4, X5`", "`X0`", "aucun (PSTATE conserve)"],
            ["i386 (compatibilite)", "`int 0x80`", "`EAX`", "`EBX, ECX, EDX, ESI, EDI, EBP`", "`EAX`", "aucun"],
            ["Windows x64", "`syscall` (ntdll)", "`RAX`", "`RCX, RDX, R8, R9` + pile", "`RAX` (NTSTATUS)", "`RCX`, `R11`"],
        ],
    ))
    L.append("> [" + c("ASTUCE", "cyan") + "] Sur Arch, les numeros x86-64 sont dans `/usr/include/x86_64-linux-gnu/asm/unistd_64.h` (ou `/usr/include/asm/unistd_64.h`) et la table source du noyau dans `arch/x86/entry/syscalls/syscall_64.tbl`. Pour ARM64, la base est `include/uapi/asm-generic/unistd.h`.\n")
    L.append("### " + c("9.1 Description detaillee des syscalls essentiels", "violet") + "\n")
    by_cat = defaultdict(list)
    for info in data_syscalls.SYSCALL_INFO:
        by_cat[info[1]].append(info)
    for cat, items in sorted(by_cat.items()):
        L.append(f"#### {c('Famille : ' + cat, 'orange')}\n")
        for name, _cat, proto, role, interest in items:
            L.append(f"- {c(name, 'cyan')} (`{proto}`)\n")
            L.append(f"  - {c('Role', 'vert')} : {colorize(role)}")
            L.append(f"  - {c('Interet en reverse', 'rouge')} : {colorize(interest)}\n")
    L.append("### " + c("9.2 Table numerique complete : Linux x86-64 (syscall_64.tbl)", "cyan") + "\n")
    x86_rows = [[str(n), abi, c(name, "cyan"), entry] for n, abi, name, entry in data_syscalls.load_x86_syscalls()]
    L.append(table(["Numero", "ABI", "Nom", "Point d'entree noyau"], x86_rows))
    L.append("### " + c("9.3 Table numerique complete : Linux AArch64 (asm-generic/unistd.h)", "cyan") + "\n")
    arm_rows = [[str(n), c(name, "cyan")] for n, name in data_syscalls.load_arm64_syscalls()]
    L.append(table(["Numero (X8)", "Nom du syscall"], arm_rows))
    return "\n".join(L)


def render_glossary():
    L = [h(2, "10. Glossaire exhaustif des termes rencontres dans les programmes", colored=True)]
    L.append(f"**{len(TERMS)}** entrees triees alphabetiquement. Chaque fiche donne la definition precise, les details techniques, un exemple concret, les lieux ou le terme apparait, un **point de vigilance**, une **commande Arch Linux** de verification et une **methode de controle** adaptee a la famille du terme.\n")
    by_letter = defaultdict(list)
    for term in TERMS:
        key = term[0].lstrip("_").upper()[:1]
        if not key.isalpha():
            key = "#"
        by_letter[key].append(term)
    L.append("### " + c("Index alphabetique", "orange") + "\n")
    L.append(" | ".join(f"[{c('Lettre ' + k, 'orange')}](#{slugify('Lettre ' + k)})" for k in sorted(by_letter)) + "\n")
    counter = 0
    for letter in sorted(by_letter):
        L.append(f"### {c('Lettre ' + letter, 'orange')}\n")
        for term, cat, definition, details, exemple, lieux in sorted(by_letter[letter], key=lambda t: t[0].lower()):
            counter += 1
            meta_color, vigilance, cmd, methode = CATEGORY_META.get(cat, DEFAULT_META)
            L.append(f"#### {counter}. {c(term, meta_color)}\n")
            L.append(f"- {c('Categorie', 'cyan')} : {colorize(cat)}")
            L.append(f"- {c('Definition', 'vert')} : {colorize(definition)}")
            L.append(f"- {c('Details techniques', 'cyan')} : {colorize(details)}")
            L.append(f"- {c('Exemple concret', 'orange')} : `{exemple}`")
            L.append(f"- {c('Ou le rencontrer', 'violet')} : {colorize(lieux)}")
            L.append(f"- {c('Point de vigilance', 'rouge')} : {colorize(vigilance)}")
            L.append(f"- {c('Commande Arch Linux', 'orange')} :")
            L.append(code("bash", cmd))
            L.append(f"- {c('Methode de verification', 'vert')} : {colorize(methode)}")
            L.append(f"- {c('Fiche de revision', 'jaune')} : Savoir definir **{term}** en une phrase, citer un exemple observe dans un binaire et indiquer la commande qui permet de le verifier.\n")
    return "\n".join(L)


def render_method():
    L = [h(2, "11. Methodologie pas a pas : du premier octet au rapport final", colored=True)]
    L.append(promote_headings(colorize_block(content_method.METHOD_CONTENT), 2))
    return "\n".join(L)


def render_exploit():
    L = [h(2, "12. Exploitation, anti-analysis, fuzzing et defense", colored=True)]
    L.append(promote_headings(colorize_block(content_exploit.EXPLOIT_CONTENT), 2))
    return "\n".join(L)


def render_resources():
    L = [h(2, "13. Ressources, livres, cours, CTF et cadre legal", colored=True)]
    L.append(promote_headings(colorize_block(content_resources.RESOURCES_CONTENT), 2))
    return "\n".join(L)


def render_footer():
    L = ["---\n"]
    L.append("## " + c("Conclusion", "vert") + "\n")
    L.append("La reverse engineering se maitrise par la **pratique methodique** : chaque binaire est une hypothese a verifier, chaque instruction a une consequence sur les registres et la memoire, chaque syscall raconte une intention. Sur **Arch Linux**, la transparence du systeme, la fraicheur de la toolchain et la puissance de l'isolation (QEMU/KVM, namespaces, seccomp) offrent un environnement ideal pour progresser du premier `objdump` jusqu'a l'analyse de firmware, de runtimes modernes et de logiciels complexes.\n")
    L.append("> [" + c("RAPPEL", "rose") + "] Apprenez sur vos propres programmes, sur des challenges CTF et dans des laboratoires autorises. Documentez, verifiez, respectez le cadre legal et partagez vos connaissances de maniere responsable.\n")
    L.append("---\n")
    L.append(f"{c('REVERSE_ENGINEERING', 'vert')} — {c('Auteur', 'orange')} : **hackers tchad** — Guide de reference sur **Arch Linux**.\n")
    return "\n".join(L)


def main():
    sections = [
        ("1", "Environnement Arch Linux : installation, pacman et laboratoire", render_arch),
        ("2", "Langages de programmation : comprendre ce qui produit le binaire", render_languages),
        ("3", "Applications et outils : catalogue complet pour Arch Linux", render_tools),
        ("4", "Commandes Arch Linux : reference pratique commentee", render_commands),
        ("5", "Formats binaires, ABI, memoire et protections", render_formats),
        ("6", "Registres, drapeaux et encodage des instructions", render_registers),
        ("7", "Reference complete des instructions x86-64", render_x86),
        ("8", "Reference AArch64 (ARM64) : instructions, registres et directives", render_arm),
        ("9", "Table complete des appels systeme Linux (x86-64 et AArch64)", render_syscalls),
        ("10", "Glossaire exhaustif des termes rencontres dans les programmes", render_glossary),
        ("11", "Methodologie pas a pas : du premier octet au rapport final", render_method),
        ("12", "Exploitation, anti-analysis, fuzzing et defense", render_exploit),
        ("13", "Ressources, livres, cours, CTF et cadre legal", render_resources),
    ]
    parts = [build_header(sections)]
    for num, title, fn in sections:
        print("Rendu section", num, "...", flush=True)
        parts.append(fn())
    parts.append(render_footer())
    content = "\n".join(parts)
    # Normalisation des fins de ligne et suppression de lignes-blanches triples
    content = content.replace("\r\n", "\n")
    while "\n\n\n\n" in content:
        content = content.replace("\n\n\n\n", "\n\n\n")
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    lines = content.split("\n")
    print(f"Ecrit : {OUT}")
    print(f"Lignes : {len(lines)} | Octets : {os.path.getsize(OUT)}")
    assert len(lines) > 7000, "Moins de 7000 lignes !"


if __name__ == "__main__":
    main()
