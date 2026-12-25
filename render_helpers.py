# -*- coding: utf-8 -*-
"""Coloration des mots importants, metadonnees par categorie et outils de rendu."""

import re
from common import COLORS, c, note

# Vocabulaire colore par famille (ordre : du plus specifique au plus general)
KEYWORD_COLORS = {
    # Rouge : securite, vulnerabilites, protections, erreurs
    "vulnerabilite": "rouge", "vulnerabilites": "rouge", "exploitation": "rouge",
    "exploit": "rouge", "overflow": "rouge", "use-after-free": "rouge",
    "double free": "rouge", "canary": "rouge", "ROP": "rouge", "JOP": "rouge",
    "SROP": "rouge", "shellcode": "rouge", "ASLR": "rouge", "NX": "rouge",
    "DEP": "rouge", "RELRO": "rouge", "PIE": "rouge", "seccomp": "rouge",
    "SIGSEGV": "rouge", "SIGABRT": "rouge", "SIGTRAP": "rouge", "SIGILL": "rouge",
    "SIGSYS": "rouge", "SIGALRM": "rouge", "anti-debugging": "rouge",
    "anti-debug": "rouge", "anti-VM": "rouge", "malware": "rouge",
    "rootkit": "rouge", "ransomware": "rouge", "injection": "rouge",
    "format string": "rouge", "ptrace": "rouge", "taint": "rouge",
    "attaque": "rouge", "faiblesse": "rouge", "corruption": "rouge",
    "debug": "rouge", "debogage": "rouge", "faille": "rouge",
    # Vert : methodes, resultats, bonnes pratiques, architecture
    "reverse engineering": "vert", "reverse": "vert", "decompilation": "vert",
    "desassemblage": "vert", "decompilateur": "vert", "desassembleur": "vert",
    "analyse": "vert", "analyseur": "vert", "methode": "vert",
    "methodologie": "vert", "reconstruction": "vert", "validation": "vert",
    "fuzzing": "vert", "instrumentation": "vert", "emulation": "vert",
    "execution symbolique": "vert", "couverture": "vert", "reproductible": "vert",
    "securite": "vert", "isolation": "vert", "sandbox": "vert",
    "attestation": "vert", "verification": "vert", "remediation": "vert",
    "ABI": "vert", "syscall": "vert", "syscalls": "vert", "pagination": "vert",
    "MMU": "vert", "TLB": "vert", "bootloader": "vert", "noyau": "vert",
    # Cyan : formats, structures, donnees, systeme de fichiers
    "ELF": "cyan", "PE": "cyan", "Mach-O": "cyan", "DEX": "cyan",
    "APK": "cyan", "WASM": "cyan", "section": "cyan", "segment": "cyan",
    "en-tete": "cyan", "header": "cyan", "symbole": "cyan", "symboles": "cyan",
    "relocation": "cyan", "relocations": "cyan", "GOT": "cyan", "PLT": "cyan",
    "IAT": "cyan", "EAT": "cyan", "TEB": "cyan", "PEB": "cyan",
    "pile": "cyan", "tas": "cyan", "heap": "cyan", "stack": "cyan",
    "registre": "cyan", "registres": "cyan", "drapeaux": "cyan",
    "RFLAGS": "cyan", "PSTATE": "cyan", "endianness": "cyan",
    "little-endian": "cyan", "big-endian": "cyan", "hexdump": "cyan",
    "structure": "cyan", "protobuf": "cyan", "DWARF": "cyan", "PDB": "cyan",
    # Orange : outils, commandes, compilation, Arch
    "Arch Linux": "orange", "pacman": "orange", "AUR": "orange", "makepkg": "orange",
    "Ghidra": "orange", "radare2": "orange", "IDA": "orange", "GDB": "orange",
    "pwndbg": "orange", "GEF": "orange", "strace": "orange", "ltrace": "orange",
    "Frida": "orange", "QEMU": "orange", "Valgrind": "orange", "angr": "orange",
    "Z3": "orange", "Capstone": "orange", "Keystone": "orange", "Unicorn": "orange",
    "pwntools": "orange", "ROPgadget": "orange", "YARA": "orange",
    "Volatility": "orange", "Wireshark": "orange", "tcpdump": "orange",
    "binwalk": "orange", "readelf": "orange", "objdump": "orange", "nm": "orange",
    "strings": "orange", "xxd": "orange", "checksec": "orange", "gcc": "orange",
    "clang": "orange", "nasm": "orange", "systemd": "orange", "libvirt": "orange",
    "xfce": "orange", "commandes": "orange", "commande": "orange",
    # Violet : cryptographie, langages, concepts theoriques
    "cryptographie": "violet", "chiffrement": "violet", "dechiffrement": "violet",
    "AES": "violet", "RSA": "violet", "SHA-256": "violet", "RC4": "violet",
    "Base64": "violet", "XOR": "violet", "hash": "violet", "clef": "violet",
    "cle": "violet", "signature": "violet", "certificat": "violet",
    "C++": "violet", "Rust": "violet", "Go": "violet", "Python": "violet",
    "Java": "violet", "C#": "violet", "JavaScript": "violet", "Swift": "violet",
    "Delphi": "violet", "assembleur": "violet", "compilateur": "violet",
    "runtime": "violet", "interpreteur": "violet", "bytecode": "violet",
    "vtable": "violet", "objet": "violet", "classe": "violet",
    "pointeur": "violet", "alignment": "violet", "alignement": "violet",
    # Rose : obligations legales, avertissements, CTF
    "legal": "rose", "autorisation": "rose", "ethique": "rose",
    "divulgation": "rose", "licence": "rose", "CTF": "rose", "crackme": "rose",
    "lab": "rose", "VM": "rose", "snapshot": "rose", "IO": "rose", "IOC": "rose",
    # Jaune :.py important, etapes
    "IMPORTANT": "jaune", "ATTENTION": "jaune", "METHODE": "jaune",
    "THEORIE": "jaune", "OUTIL": "jaune", "COMMANDE": "jaune",
    "LEGAL": "jaune", "ASTUCE": "jaune",
}

# Tri par longueur decroissante pour eviter les correspondances partielles
KEYWORDS = sorted(KEYWORD_COLORS.items(), key=lambda kv: -len(kv[0]))
KEYWORD_RE = re.compile(
    r"(?<![A-Za-z0-9_/-])(?:" + "|".join(re.escape(k) for k, _ in KEYWORDS) + r")(?![A-Za-z0-9_/-])"
)
COLOR_BY_WORD = dict(KEYWORD_COLORS)

PROTECT_RE = re.compile(
    r"(<span\b[^>]*>.*?</span>|`[^`]*`|\[[^\]]*\]\([^)]*\)|\*\*[^*]+\*\*|<https?://[^>]+>|https?://[^\s)\]|;]+)",
    re.DOTALL,
)


def colorize(text, max_per_line=14):
    """Colore les termes techniques hors code, liens et balises deja presentes."""
    parts = PROTECT_RE.split(text)
    count = 0
    out = []
    for part in parts:
        if not part:
            continue
        if PROTECT_RE.fullmatch(part) or part.startswith("```"):
            out.append(part)
            continue
        if part.startswith("http") or part.startswith("|") and "---" in part:
            out.append(part)
            continue

        def repl(m):
            nonlocal count
            word = m.group(0)
            if count >= max_per_line:
                return word
            color = COLOR_BY_WORD.get(word) or COLOR_BY_WORD.get(word.lower())
            if not color:
                return word
            count += 1
            return c(word, color)

        out.append(KEYWORD_RE.sub(repl, part))
    return "".join(out)


def colorize_block(text):
    """Colorise un bloc multi-lignes sans toucher aux fences de code."""
    lines = text.split("\n")
    in_code = False
    result = []
    for line in lines:
        if line.lstrip().startswith("```"):
            in_code = not in_code
            result.append(line)
            continue
        result.append(line if in_code else colorize(line))
    return "\n".join(result)


def slugify(title):
    """Ancre GitHub-compatible pour un titre."""
    s = re.sub(r"<[^>]+>", "", title)
    s = re.sub(r"\*\*|`", "", s)
    s = s.lower().strip()
    s = re.sub(r"[^\w\s-]", "", s, flags=re.UNICODE)
    s = re.sub(r"\s+", "-", s)
    return s


def h(level, title, colored=True):
    """Titre avec ancre implicite GitHub (coloration optionnelle du titre)."""
    label = colorize(title) if colored else title
    return f"\n{'#' * level} {label}\n"


def proto(label, value, color="cyan"):
    return f"- {c(label, color, bold=True)} : {value}"


# Metadonnees par categorie du glossaire :
# (couleur, point_de_vigilance, commande_arch, methode_de_verification)
CATEGORY_META = {
    "Programmation": ("violet", "Distinguer toujours la semantics du langage de l'optimisation du compilateur : une boucle C peut devenir SIMD, un appel peut etre inline.", "gcc -O0 -g -S -masm=intel lab.c ; gcc -O2 -S -masm=intel lab.c", "Comparer le code genere a differentes optimisations et verifier les types (signe, taille, alignement)."),
    "Binaire": ("cyan", "Ne jamais confondre offset fichier, RVA et adresse virtuelle (VA) ; l'ASLR decale VA mais pas les offsets.", "readelf -hW prog ; readelf -lW prog ; objdump -d -M intel prog", "Relever e_entry, e_phoff, e_shoff, puis convertir VA -> offset via les segments PT_LOAD."),
    "Systeme": ("cyan", "Verifier le niveau de privilege (ring 0 / ring 3, EL0..EL3) et la version du noyau avant de conclure.", "uname -r ; cat /proc/sys/kernel/randomize_va_space ; man 2 <syscall>", "Observer les syscalls reels avec strace et la configuration noyau dans /proc et /usr/lib/modules."),
    "Analyse": ("vert", "Formuler une hypothese testable ; une observation statique doit etre confirmee par l'execution.", "r2 -AA prog ; afl ; objdump -d -M intel prog", "Croiser les xrefs statiques, les traces dynamiques et le comportement observe dans GDB/Frida."),
    "Securite": ("rouge", "Lister les mitigations avant toute exploitation : Canary, NX, PIE, RELRO, CET, seccomp.", "checksec --file=./prog ; cat /proc/PID/status | grep Seccomp", "Verifier chaque protection et adapter la strategie (ROP, leak, arbitrary write, JOP)."),
    "Outil": ("orange", "Connaitre les limites et le format de sortie de chaque outil ; un outil ne remplace pas la comprehension.", "<commande> --help ; man <outil>", "Lire la page de manuel, tester sur un binaire de lab connu, puis automatiser avec un script."),
    "Linux": ("cyan", "Sur Arch, la plupart des informations processes sont exposees dans /proc et /sys sous forme de texte.", "cat /proc/self/maps ; ps -ef ; ss -tulpn ; journalctl -k", "Consulter /proc/<pid>/maps, status, fd et les manpages `man 2` pour les syscall."),
    "Donnees": ("cyan", "Verifier la largeur (8/16/32/64 bits), le signe et l'endianness avant d'interpreter une valeur.", "xxd -g 1 -l 256 fichier ; python -c \"import struct; ...\"", "Comparer les octets bruts avec la structure C et le layout du compilateur (offsetof, sizeof)."),
    "Assembleur": ("violet", "Une instruction peut avoir plusieurs encodages ; la taille exacte compte pour le patching.", "nasm -f elf64 lab.asm ; objdump -d -M intel lab", "Assembler un extrait avec NASM/Keystone et comparer les octets obtenus au binaire analyse."),
    "CPU": ("cyan", "Les drapeaux, l'ordre des operateurs et les effets de bord dependent du jeu d'instructions.", "lscpu ; objdump -d -M intel prog ; cat /proc/cpuinfo", "Verifier le manuel Intel SDM ou ARM ARM pour l'effet exact sur les drapeaux et les exceptions."),
    "Architecture": ("vert", "Identifier l'ISA, le mode (64/32 bits), l'endianness et l'ABI avant toute desassemblage.", "file prog ; uname -m ; lscpu ; readelf -h prog", "Verifier e_machine, EI_CLASS, EI_DATA et les registres d'arguments de l'ABI cible."),
    "Windows": ("orange", "Les adresses internes (TEB/PEB, modules) sont accedees via GS:[0] en x64 et FS:[0] en x86.", "dumpbin /all prog.exe ; pefile ; x64dbg (VM isolee)", "Lire TEB/PEB en debut de fonctions suspectes et lister les imports/DLL de la table IAT."),
    "Crypto": ("violet", "Une constante connue (S-box AES, seed SHA, 'expand 32-byte k') identifie immediatement l'algorithme.", "strings -a -t x prog | rg -i 'aes|sha|key' ; r2 -c '/x 637c777b' prog", "Chercher les constantes, les tables de substitution et les appels a libcrypto ; recuperer les clefs par hooking."),
    "Registre": ("cyan", "Distinguer registres generaux, systeme, MSR, SIMD et registres de debug/controle.", "gdb> info registers ; r2> dr", "Suivre les ecritures/lectures du registre dans les xrefs et verifier les registres callee-saved de l'ABI."),
    "Reseau": ("orange", "Les champs multi-octets des protocoles sont generalement big-endian (network byte order).", "ss -tulpn ; tcpdump -i any -n -A ; tshark -r cap.pcap", "Capturer le trafic en VM isolee, decouper les messages puis ecrire un parseur Python struct/construct."),
    "Exploitation": ("rouge", "Un exploit fiable depend de l'alignement de pile, des offsets et de l'ASLR : tout doit etre verifie.", "checksec ; gdb -q ; ropper ; python -c \"from pwn import *\"", "Reproduire le crash en lab, mesurer l'offset avec cyclic, puis valider la chane pas a pas sous GDB."),
    "Compilation": ("orange", "Les options -O, -fPIE, -fstack-protector, -z relro/now et -D_FORTIFY_SOURCE changent radicalement le binaire.", "gcc -O2 -fPIE -pie -fstack-protector-strong -Wl,-z,relro,-z,now -o secure lab.c", "Compiler plusieurs variantes et comparer `checksec` + `objdump -d -M intel` cote a cote."),
    "Malware": ("rouge", "Ne jamais executer un echantillon suspect hors VM isolee avec snapshot et reseau coupe.", "sha256sum sample ; file -k sample ; yara rules.yar sample ; binwalk -E sample", "Travailler d'abord en statique (hash, strings, imports, YARA), puis en dynamique sous VM jetable."),
    "Memoire": ("cyan", "Distinguer adresse virtuelle, physique, page, segment, mapping anonyme et fichier mappe.", "cat /proc/self/maps ; pmap -x $$ ; gdb> info proc mappings", "Lire la carte memoire du processus et verifier les droits r/-/w/x de chaque region."),
    "Debogage": ("orange", "Un breakpoint logiciel modifie le code (0xCC) : utilisez des breakpoints materiels face a du code auto-verifie.", "gdb -q ./prog ; hbreak *0x401234 ; info registers ; x/16gx $rsp", "Verifier l'etat des registres, de la pile et des drapeaux a chaque etape ; sauvegarder les sessions."),
    "Vulnerabilite": ("rouge", "Identifier la classe CWE, la cause racine, le precondition et l'impact avant de proposer un correctif.", "gcc -fsanitize=address,undefined -g -o asan_lab lab.c ; ./asan_lab", "Reproduire avec un minimum de donnees (afl-tmin), puis confirmer avec ASan/Valgrind et proposer le patch."),
    "Android": ("violet", "Un APK melange code Java/Kotlin (DEX), ressources AXML et bibliotheques natives .so (souvent ARM64).", "aapt2 dump badging app.apk ; apktool d ; jadx ; frida -U -f pkg -l hook.js", "Lire le manifeste et les permissions, decompiler le DEX, puis analyser les .so sensibles avec Ghidra."),
    "Langage": ("violet", "Connaitre le runtime (GC, metadata, bytecode) est souvent plus rentable que de lire le binaire hote.", "file prog ; strings prog | head ; readelf -S prog", "Identifier les sections/metadata caracteristiques (gopclntab, .gopclntab, #Strings, .pyc) et choisir le decompilateur."),
    "ELF": ("cyan", "Un ELF sans table des sections peut rester parfaitement executable : les Program Headers suffisent au chargement.", "readelf -hW -lW -dW -rW prog ; objdump -d -M intel prog", "Lire Elf64_Ehdr puis les PT_LOAD pour convertir VA <-> offset ; verifier PT_INTERP, GNU_STACK et GNU_RELRO."),
    "C++": ("violet", "Le mangling Itanium (`_Z...`) encode les types et la signature ; le demangling recupere une grande partie du design.", "nm -C prog ; c++filt _Z3fooi ; objdump -C -d prog", "Demangler les symboles, reconstruire les vtables et les RTTI, puis typer les methodes dans le decompilateur."),
    "Arch Linux": ("orange", "Verifier l'integrite des paquets et maintenir une liste de paquets pour la reproductibilite du lab.", "pacman -Qqe > pkglist.txt ; pacman -Qkk ; yay -Ss <outil>", "Documenter les versions (pacman -Qi, pip freeze) et lire les PKGBUILD avant installation depuis l'AUR."),
    "PE": ("cyan", "Toute adresse RVA doit etre convertie en offset fichier via la table des sections ; ajouter ImageBase pour obtenir une VA.", "dumpbin /all app.exe ; readpe ; python -c \"import pefile; ...\"", "Verifier MZ/PE, ImageBase, AddressOfEntryPoint, Data Directories (Import, Export, Reloc, Debug)."),
    "ARM": ("cyan", "Ne pas confondre ARM32 (A32/T32) et AArch64 (A64) : registres, drapeaux et conventions different.", "readelf -h prog ; r2 -a arm64 -AA prog ; qemu-arm64 -L ./ prog", "Identifier e_machine (183=AArch64, 40=ARM), verifier PSTATE et les motifs ADRP+ADD / LDP/STP."),
    "Execution": ("vert", "Suivre le chemin de _start a main, puis les constructeurs .init_array avant toute execution de la logique.", "readelf -h prog | grep Entry ; gdb -q ./prog -ex 'b _start' -ex run", "Poser un breakpoint sur _start, __libc_start_main, puis sur les constructeurs et enfin main."),
    "C": ("violet", "Le C ne verifie ni les bornes ni le signe : chaque operation arithmetique est modulo 2^n et chaque pointeur est brut.", "gcc -O0 -g -no-pie -o lab lab.c ; objdump -d -M intel --disassemble=f lab", "Reconstituer les prototypes exacts (size_t vs int, char* vs uint8_t*) avant de lire le pseudo-C."),
    "Theorie": ("violet", "Une definition precise evite les confusions entre termes proches (par ex. shellcode vs payload, packing vs chiffrement).", "man 2 <nom> ; info gcc ; <doc officielle>", "Relier le terme a un exemple concret dans un binaire de lab et a une commande de verification."),
    ".NET": ("violet", "Les metadonnees CIL restent lisibles meme sans symboles : le nom des types et methodes est embed.", "ilspycmd app.dll -o out ; ilspycmd -il app.dll", "Decompiler en C#, lire les metadonnees (#Strings, #US), verifier reflection et P/Invoke."),
    "Legal": ("rose", "Verifier l'autorisation ecrite, le périmètre et le droit applicable avant toute analyse de tiers.", "cat security.txt ; git log -- <fichier> ; licence du projet", "Consigner la source, l'autorisation, la date et le cadre legal dans le journal d'analyse."),
    "Instrumentation": ("orange", "Hooker une fonction donne les donnees en clair aux frontieres (avant chiffrement, avant comparaison).", "frida -f ./prog -l hook.js --no-pause ; LD_PRELOAD=./hook.so ./prog", "Choisir le point d'interception (libc, SSL_read, EVP_*, methode Java) et logger arguments/retours."),
    "Virtualisation": ("orange", "Une VM de malware doit etre jetable : snapshot propre, reseau isole, pas de dossier partage.", "virsh snapshot-create-as vm clean ; virsh snapshot-revert vm clean ; tcpdump -i virbr99", "Verifier la configuration reseau libvirt et revenir au snapshot apres chaque execution suspecte."),
    "Heap": ("cyan", "Le tas glibc evolue par version (tcache, Safe-Linking, suppression des hooks) : connaitre la version est indispensable.", "ldd --version ; git clone https://github.com/shellphish/how2heap", "Reproduire le motif sur la version exacte de glibc presente dans l'environnement cible."),
    "Java": ("violet", "Le constant pool et la table des methodes rendent un `.class` tres expressif meme obfusque.", "javap -c -p -constants Classe.class ; java -jar cfr.jar app.jar", "Lire les constantes, decompiler, puis identifier reflection, ClassLoader et appels natifs JNI."),
    "x86": ("cyan", "Surveillance de l'alignement de la pile (16 octets avant call) et de la direction des comparaisons (CMP a, b).", "objdump -d -M intel prog ; nasm -f elf64 ; gdb", "Verifier les conditions de saut (signed/unsigned), les drapeaux et les effets de bord des instructions."),
    "Patching": ("orange", "Un patch doit respecter la taille exacte des instructions ecrasees et les droits de la section.", "r2 -w prog ; wa jmp 0x401260 @ 0x401234 ; qs", "Mesurer la taille des octets remplaces, calculer rel32 et conserver l'original + hash."),
    "Embarque": ("cyan", "Un firmware contient souvent plusieurs architectures et systemes de fichiers compresses ; identifier avant d'emuler.", "binwalk -Me fw.bin ; binwalk -E fw.bin ; qemu-mipsel -L ./ ./bin", "Cartographier les offsets, extraire, identifier e_machine puis emuler en user-mode ou system-mode."),
    "Reverse": ("vert", "La reverse engineering est une demarche iterative : observer, hypotheser, verifier, documenter.", "ghidraRun ; r2 -AA ; gdb -q ; strace -f", "Ecrire le journal d'analyse au fur et a mesure avec hypotheses, commandes et preuves."),
    "Ghidra": ("orange", "Le pseudo-C est une reconstruction : corriger les prototypes et les types avant d'en tirer une conclusion.", "ghidraRun ; analyzeHeadless project -import prog -postScript s.py", "Renommer les fonctions (N), definir les types (Y), creer les structures et suivre les xrefs."),
    "Hook": ("orange", "Un hook modifie le flot ou intercepte les arguments : placer-le au plus pres de la donnee en clair.", "frida -f ./prog -l hook.js --no-pause ; Interceptor.attach", "Verifier la signature de la fonction cible, logger args/retour, puis restaurer le comportement si besoin."),
    "Obfuscation": ("violet", "Ne pas tout deobfusquer : identifier les frontieres fonctionnelles (entrees/sorties, syscalls, comparaisons).", "r2 -AA ; angr ; unicorn ; gdb (step) ; binwalk -E", "Tracer l'execution pour recuperer les chaines/constantes decodees, puis documenter l'algorithme."),
    "ABI": ("vert", "L'ABI fixe l'emplacement exact des arguments, du retour, des registres preservés et de l'alignement de la pile.", "man 2 syscall ; cat /usr/include/x86_64-linux-gnu/asm/unistd_64.h", "Verifier les 6 premiers arguments SysV (RDI..R9) et le 4e argument syscall dans R10."),
    "Format": ("cyan", "Un format binaire se lit champ par champ avec les offsets, la largeur et l'endianness documentes.", "xxd -l 256 prog ; readelf -hW prog ; dumpbin /all prog.exe", "Decoder les 64 premiers octets a la main puis confirmer avec l'outil de la famille correspondante."),
}

DEFAULT_META = (
    "cyan",
    "Verifier le contexte d'execution (architecture, privileges, version du runtime) avant de generaliser.",
    "file prog ; strings -a -t x prog ; r2 -AA prog",
    "Croiser les donnees statiques (sections, xrefs) et dynamiques (strace, GDB, Frida).",
)
