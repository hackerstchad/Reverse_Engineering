# -*- coding: utf-8 -*-
"""Formats binaires, ABI, memoire et protections : reference detaillee."""

FORMATS_CONTENT = r"""
## 1. Format <span style="color:#FFB86C">**ELF**</span> (Executable and Linkable Format)

ELF est le format natif de Linux/Arch. Une meme structure sert aux fichiers objets (`ET_REL`), aux executables (`ET_EXEC`), aux bibliotheques partagees et aux PIE (`ET_DYN`) et aux core dumps (`ET_CORE`). Une vue double coexiste :
- **Vue liaison** (Sections : `Section Header Table`) : utile au linker et au debogueur.
- **Vue execution** (Segments : `Program Header Table`) : utile au noyau et au dynamic linker.

### 1.1 Elf64_Ehdr (64 octets, debut du fichier)

| Offset | Taille | Champ | Signification |
|---|---|---|---|
| 0x00 | 16 | `e_ident` | Magic `7F 45 4C 46`, `EI_CLASS` (1=32, 2=64), `EI_DATA` (1=LE, 2=BE), `EI_VERSION`, `EI_OSABI`, `EI_ABIVERSION`, padding |
| 0x10 | 2 | `e_type` | `ET_REL=1`, `ET_EXEC=2`, `ET_DYN=3` (PIE ou .so), `ET_CORE=4` |
| 0x12 | 2 | `e_machine` | `EM_X86_64=62`, `EM_386=3`, `EM_AARCH64=183`, `EM_ARM=40`, `EM_MIPS=8`, `EM_RISCV=243` |
| 0x14 | 4 | `e_version` | `EV_CURRENT=1` |
| 0x18 | 8 | `e_entry` | Adresse virtuelle de la premiere instruction (`_start`) |
| 0x20 | 8 | `e_phoff` | Offset fichier de la Program Header Table |
| 0x28 | 8 | `e_shoff` | Offset fichier de la Section Header Table (0 si strippe) |
| 0x30 | 4 | `e_flags` | Drapeaux specifiques a l'architecture |
| 0x34 | 2 | `e_ehsize` | Taille de l'en-tete ELF (64) |
| 0x36 | 2 | `e_phentsize` | Taille d'un Program Header (56 en 64 bits) |
| 0x38 | 2 | `e_phnum` | Nombre de Program Headers |
| 0x3A | 2 | `e_shentsize` | Taille d'un Section Header (64 en 64 bits) |
| 0x3C | 2 | `e_shnum` | Nombre de Section Headers |
| 0x3E | 2 | `e_shstrndx` | Index de la section contenant les noms de sections (`.shstrtab`) |

```bash
readelf -hW ./prog
xxd -l 64 ./prog              # lire e_ident et les premiers champs a la main
```

### 1.2 Elf64_Phdr (56 octets) — Program Headers (segments)

| Offset | Champ | Signification |
|---|---|---|
| 0x00 | `p_type` | `PT_LOAD=1`, `PT_DYNAMIC=2`, `PT_INTERP=3`, `PT_NOTE=4`, `PT_PHDR=6`, `PT_GNU_STACK=0x6474e551`, `PT_GNU_RELRO=0x6474e552`, `PT_TLS=7` |
| 0x04 | `p_flags` | `PF_X=1`, `PF_W=2`, `PF_R=4` (combinaisons : R=4, RX=5, RW=6, RWX=7) |
| 0x08 | `p_offset` | Offset dans le fichier |
| 0x10 | `p_vaddr` | Adresse virtuelle de chargement |
| 0x18 | `p_paddr` | Adresse physique (ignore sur la plupart des OS) |
| 0x20 | `p_filesz` | Taille des octets copies depuis le fichier |
| 0x28 | `p_memsz` | Taille en memoire (>= `p_filesz` ; le complement est zero-fill : `.bss`) |
| 0x30 | `p_align` | Alignement (0, 1 ou puissance de 2 ;generalement 0x1000 = 4 Ko) |

Conversion adresse virtuelle -> offset fichier (essentielle pour patcher) :

```python
def vaddr_to_offset(elf, vaddr):
    for seg in elf.iter_segments():
        if seg['p_type'] == 'PT_LOAD' and seg['p_vaddr'] <= vaddr < seg['p_vaddr'] + seg['p_filesz']:
            return seg['p_offset'] + (vaddr - seg['p_vaddr'])
    raise ValueError("adresse non presente dans un segment charge depuis le fichier")
```

### 1.3 Sections ELF courantes

| Section | Contenu | Droits | Interet en reverse |
|---|---|---|---|
| `.text` | Code machine executable | R-X | Corps des fonctions, gadgets ROP |
| `.plt` | Procedure Linkage Table (trampolines d'imports) | R-X | Appels vers fonctions externes |
| `.got`, `.got.plt` | Global Offset Table | RW- (ou R-- si Full RELRO) | Adresses resolues, cible de GOT overwrite |
| `.rodata` | Constantes, chaines, tables, S-boxes | R-- | Messages, clefs, magic numbers |
| `.data` | Globales initialisees | RW- | Variables globales, pointeurs |
| `.bss` | Globales non initialisees (zero-fill) | RW- | Tampons globaux, etat non initialise (info leak) |
| `.dynsym` / `.dynstr` | Symboles et chaines dynamiques | R-- | Imports/exports visibles meme apres strip |
| `.symtab` / `.strtab` | Symboles statiques (debug) | R-- | Noms de fonctions/variables (absents si strippe) |
| `.rela.plt` / `.rela.dyn` | Relocations | R-- | Resolution GOT/PLT, PIE |
| `.init` / `.init_array` | Constructeurs executes avant `main` | R-X / RW- | Initialisation, anti-analysis, packing |
| `.fini` / `.fini_array` | Destructeurs executes a `exit` | R-X / RW- | Nettoyage, persistance |
| `.eh_frame` | Informations d'unwind DWARF CFI | R-- | Backtraces sans frame pointer |
| `.debug_*` | DWARF (types, lignes, variables) | - | Present avec `-g`, supprime par `strip` |
| `.dynamic` | Entrees `DT_NEEDED`, `DT_SONAME`, `DT_BIND_NOW`... | RW- | Dependances, Full RELRO |

### 1.4 Dynamique ELF : `DT_*` et resolution PLT/GOT

```bash
readelf -dW ./prog              # DT_NEEDED, DT_RPATH, DT_RUNPATH, DT_BIND_NOW, DT_FLAGS_1
objdump -R ./prog               # Relocations : JUMP_SLOT (PLT), GLOB_DAT, RELATIVE
LD_BIND_NOW=1 ./prog            # forcer la resolution immediate
LD_DEBUG=bindings ./prog        # tracer la resolution des symboles
LD_PRELOAD=./hook.so ./prog     # interposition de fonctions libc
```

Mecanisme du premier appel a `puts@plt` :
1. `jmp qword ptr [got_entry]` : initialement, `got_entry` pointe vers `plt+6` (push de l'index de relocation + `jmp ld.so`).
2. `ld.so` resout `puts` dans `libc.so.6`, ecrit son adresse reelle dans `got_entry`, puis sautea `puts`.
3. Les appels suivants sautent directement via `got_entry` (lazy binding). Avec Full RELRO, toutes les entrees sont resoles au demarrage puis la page GOT passe en lecture seule.

---

## 2. Format <span style="color:#FFB86C">**PE**</span> (Portable Executable, Windows)

### 2.1 Structure en cascade

1. **DOS Header** (64 octets) : `e_magic = "MZ"` (0x5A4D), `e_lfanew` (offset 0x3C) -> adresse du PE Header.
2. **DOS Stub** : petit programme « This program cannot be run in DOS mode ».
3. **PE Signature** : `"PE\0\0"` (0x00004550).
4. **COFF File Header** (20 octets) : `Machine` (0x8664=x64, 0x014c=i386, 0xAA64=ARM64), `NumberOfSections`, `TimeDateStamp`, `PointerToSymbolTable`, `NumberOfSymbols`, `SizeOfOptionalHeader`, `Characteristics` (`IMAGE_FILE_EXECUTABLE_IMAGE`, `IMAGE_FILE_DLL`, `IMAGE_FILE_RELOCS_STRIPPED`).
5. **Optional Header** (240 octets en PE32+, 224 en PE32) : `Magic` (0x20B=PE32+, 0x10B=PE32), `AddressOfEntryPoint` (RVA), `ImageBase` (defaut 0x140000000 pour DLL/exe x64), `SectionAlignment` (0x1000), `FileAlignment` (0x200), `SizeOfImage`, `SizeOfHeaders`, `Subsystem` (2=GUI, 3=CUI), `DllCharacteristics` (DYNAMIC_BASE=ASLR, NX_COMPAT=DEP, HIGH_ENTROPY_VA, FORCE_INTEGRITY, GUARD_CF, CET), `NumberOfRvaAndSizes`, **Data Directories** (16 entrees : Export, Import, Resource, Exception, Security, Base Relocation, Debug, Architecture, Global PTR, TLS, Load Config, Bound Import, IAT, Delay Import, COM, Reserved).
6. **Section Table** : 40 octets par section (`Name`, `VirtualSize`, `VirtualAddress`=RVA, `SizeOfRawData`, `PointerToRawData`, `Characteristics`).
7. **Sections** : `.text`, `.rdata`, `.data`, `.rsrc`, `.reloc`, `.pdata`, `.xdata`, plus **Overlay** eventuel apres la derniere section.

### 2.2 Conversions PE

```text
VA    = ImageBase + RVA                 (en tenant compte du slide ASLR au chargement)
RVA   = Section.VirtualAddress + offset_dans_la_section
offset_fichier = Section.PointerToRawData + (RVA - Section.VirtualAddress)
```

```python
import pefile
pe = pefile.PE("app.exe")
ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
ep_off = pe.get_offset_from_rva(ep_rva)
print(f"ImageBase={pe.OPTIONAL_HEADER.ImageBase:#x} EP_RVA={ep_rva:#x} EP_off={ep_off:#x}")
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    print("DLL :", entry.dll.decode(), [imp.name.decode() for imp in entry.imports if imp.name])
```

### 2.3 Structures Windows essentielles

| Structure | Acces | Contenu cle |
|---|---|---|
| `TEB` | `GS:[0]` (x64), `FS:[0]` (x86) | Stack limit/base, TLS, `PEB` (`GS:[0x60]` x64 / `FS:[0x30]` x86), `LastErrorValue`, SEH (x86) |
| `PEB` | `GS:[0x60]` | `BeingDebugged`, `ProcessParameters` (CommandLine, ImagePath, Environment), `LoaderData` (liste des modules), `ProcessHeap` |
| `PEB_LDR_DATA` | `PEB+0x18` | `InLoadOrderModuleList`, `InMemoryOrderModuleList`, `InInitializationOrderModuleList` |
| `UNICODE_STRING` | - | `Length` (2), `MaximumLength` (2), `Buffer` (pointeur UTF-16LE) |
| `IMAGE_DOS_HEADER` | offset 0 | `e_magic='MZ'`, `e_lfanew` |
| `IMAGE_NT_HEADERS64` | `e_lfanew` | Signature + COFF + Optional Header |
| `IMAGE_IMPORT_DESCRIPTOR` | Data Directory 1 | `OriginalFirstThunk` (INT), `Name` (DLL), `FirstThunk` (IAT) |

```bash
dumpbin /all app.exe            # tout l'en-tete (Visual Studio / wine)
dumpbin /imports app.exe        # DLL et fonctions importees
dumpbin /exports app.dll        # fonctions exportees (EAT)
pefile / readpe / pe-bear       # alternatives libres sur Arch
```

---

## 3. Format <span style="color:#FFB86C">**Mach-O**</span> (macOS / iOS)

- `mach_header_64` : magic `0xFEEDFACF` (ou `0xCFFAEDFE` si big-endian), `cputype` (`CPU_TYPE_X86_64=0x01000007`, `CPU_TYPE_ARM64=0x0100000C`), `cpusubtype`, `filetype` (`MH_EXECUTE=2`, `MH_DYLIB=6`, `MH_BUNDLE=8`), `ncmds`, `sizeofcmds`, `flags`.
- Load Commands : `LC_SEGMENT_64` (__TEXT, __DATA, __LINKEDIT), `LC_MAIN` (point d'entree), `LC_LOAD_DYLIB`, `LC_SYMTAB`, `LC_DYSYMTAB`, `LC_CODE_SIGNATURE`, `LC_FUNCTION_STARTS`, `LC_DYLD_INFO_ONLY`.
- Fat/Universal binary : magic `0xCAFEBABE` (FAT32) ou `0xCAFEBABF` (FAT64), plusieurs slices par architecture.

```bash
lipo -info App ; lipo -thin arm64 App -o app_arm64
otool -L App ; otool -tv App ; nm -m App ; jtool2 --info App ; class-dump App
```

---

## 4. <span style="color:#8BE9FD">**Disposition memoire**</span> d'un processus Linux x86-64

```text
Adresses hautes (0x7fff...ffff)
+-------------------------------------------------------------------+
| [stack]        pile (croît vers les basses adresses)   rw-        |
| ... zone non mappee (guard page) ...                               |
| [mmap]         mmap anonyme, bibliotheques .so (libc, ld.so)       |
|               -> zone PIE / ET_DYN chargee avec slide ASLR        |
| [heap]         tas (croît vers les hautes adresses, brk/mmap)  rw- |
| .bss / .data   variables globales                          rw-    |
| .rodata        constantes et chaines                       r--    |
| .plt / .text   code executable                             r-x    |
| [headers]      ELF headers                                 r--    |
+-------------------------------------------------------------------+
Adresses basses (0x0000...0000, page NULL non mappee)
```

Commandes pour l'observer :

```bash
cat /proc/self/maps
pmap -x $$
gdb> info proc mappings
r2> dm ; dm~text ; dm~heap ; dm~stack
```

> [ASTUCE] Le calcul de l'ASLR slide d'une bibliotheque : `slide = adresse_libc_chargee - ImageBase` ; puis `adresse_gadget = slide + offset_gadget dans le fichier`. Sur un PIE, la meme regle s'applique au binaire principal.

---

## 5. <span style="color:#BD93F9">**Conventions d'appel (ABI)**</span> comparees

### 5.1 System V AMD64 (Linux/Arch, macOS, BSD)

| Role | Registres | Regles |
|---|---|---|
| Arguments entiers/pointeurs 1-6 | `RDI, RSI, RDX, RCX, R8, R9` | 7e et suivants sur la pile |
| Arguments flottants 1-8 | `XMM0..XMM7` | `AL` = nombre de registres vectoriels utilises (varargs) |
| Valeur de retour | `RAX` (ou `RDX:RAX` 128 bits, `XMM0` flottant) | - |
| Callee-saved (preserver) | `RBX, RBP, R12, R13, R14, R15, RSP` | Le callee doit les restaurer |
| Caller-saved (detruits) | `RAX, RCX, RDX, RSI, RDI, R8-R11` | Le caller les sauvegarde si besoin |
| Alignement pile | `RSP % 16 == 0` juste avant `call` | Apres `call`, `RSP % 16 == 8` dans le callee |
| Syscall | `RAX`=numero ; `RDI, RSI, RDX, R10, R8, R9` | `RCX` et `R11` detruits ; retour `RAX` |

> [IMPORTANT] Dans un syscall, le 4e argument est dans **R10** et non RCX (car `syscall` detruit RCX). C'est une erreur frequente quand on ecrit un shellcode ou un ROP a la main.

### 5.2 Microsoft x64 (Windows)

| Role | Registres | Regles |
|---|---|---|
| Arguments 1-4 | `RCX, RDX, R8, R9` | 5e et suivants sur la pile |
| Shadow space | 32 octets | Le caller reserve 32 octets au-dessus de l'adresse de retour pour le callee |
| Valeur de retour | `RAX` | - |
| Callee-saved | `RBX, RBP, RDI, RSI, R12-R15, RSP, XMM6-XMM15` | - |
| Alignement pile | 16 octets avant `call` | - |
| Methodes C++ | `this` dans `RCX` | - |

### 5.3 AAPCS64 (ARM64 Linux/macOS/Windows)

| Role | Registres |
|---|---|
| Arguments 1-8 | `X0..X7` (ou `V0..V7` flottants) |
| Valeur de retour | `X0` (ou `V0`) |
| Numero de syscall | `X8`, arguments `X0..X5`, `SVC #0`, retour `X0` |
| Callee-saved | `X19..X28`, `X29` (FP), `SP`, `V8..V15` (64 bits bas) |
| Lien | `X30` (LR) |

### 5.4 Calling conventions x86 32 bits (heritage)

| Convention | Passage d'arguments | Nettoyage pile | Usage |
|---|---|---|---|
| `cdecl` | pile (droite -> gauche) | caller (`add esp, N`) | C par defaut, varargs |
| `stdcall` | pile | callee (`ret N`) | Win32 API |
| `fastcall` | `ECX, EDX` puis pile | callee | MSVC `__fastcall` |
| `thiscall` | `ECX` = this puis pile | callee / caller | Methodes C++ MSVC |
| `syscall` i386 | `EAX`=num, `EBX,ECX,EDX,ESI,EDI,EBP` | - | `int 0x80` |

---

## 6. <span style="color:#FF5555">**Protections**</span> : comprendre, verifier, contourner en lab

| Protection | Mecanisme | Verification | Strategie de contournement (lab autorise) |
|---|---|---|---|
| <span style="color:#50FA7B">**NX / DEP**</span> | Page non executable (bit NX/XD dans PTE) | `checksec`, `readelf -l \| grep GNU_STACK` | ROP/JOP, `mprotect`, `VirtualProtect` |
| <span style="color:#50FA7B">**ASLR**</span> | Randomisation pile, tas, mmap, PIE | `/proc/sys/kernel/randomize_va_space` | Info leak, bruteforce partiel (32 bits), adresse relative |
| <span style="color:#50FA7B">**PIE / PIC**</span> | Code position-independent (`ET_DYN`) | `readelf -h \| grep Type` | Leak de l'adresse d'une fonction du binaire pour calculer le slide |
| <span style="color:#50FA7B">**Stack Canary**</span> | Valeur aleatoire `fs:0x28` avant retour | `checksec --file` (`Canary found`) | Info leak du canary, arbitrary write, overwrite du handler `__stack_chk_fail` |
| <span style="color:#50FA7B">**RELRO**</span> | GOT en lecture seule apres resolution | `checksec` (`Full RELRO`) | Si Partial : GOT overwrite ; sinon cibler `.fini_array`, `__malloc_hook`, vtable |
| <span style="color:#50FA7B">**FORTIFY_SOURCE**</span> | Checks de taille a la compilation | `checksec` (`Fortify`), `nm -D \| grep fortify` | Exploiter des chemins ou tailles inconnues du compilateur |
| <span style="color:#50FA7B">**CET / CFG / PAC**</span> | Shadow stack, IBT (`endbr64`), pointeurs signes | `readelf -n`, `checksec` | Retour sur shadow stack : ROP classique bloque ; viser donnees, JOP, logique |
| <span style="color:#50FA7B">**seccomp**</span> | Filtre BPF sur les syscalls | `grep Seccomp /proc/PID/status` | Utiliser les syscalls autorises (souvent `read`/`write`/`openat`/`exit`) |
| <span style="color:#50FA7B">**Safe-Linking**</span> | Obfuscation `(ptr >> 12) ^ next` (glibc >= 2.32) | `ldd --version` | Connaitre le heap base pour calculer l'offset de tcache poisoning |

---

## 7. <span style="color:#8BE9FD">**Signaux, erreurs et codes**</span> rencontres pendant l'analyse

| Signal | Numero | Signification typique en reverse |
|---|---|---|
| `SIGSEGV` | 11 | Acces memoire invalide : NULL, pointeur pendant, overflow, page NX |
| `SIGABRT` | 6 | `abort()` : canary, `__fortify_fail`, assertion, corruption de heap detectee |
| `SIGBUS` | 7 | Acces non aligne ou mmap tronque |
| `SIGILL` | 4 | Instruction illegale (`ud2`), architecture incorrecte, shellcode mal decode |
| `SIGTRAP` | 5 | Breakpoint `int3`, Trap Flag, `rseq`, trace ptrace |
| `SIGFPE` | 8 | Division par zero (`#DE`) ou erreur flottante |
| `SIGSYS` | 31 | Syscall bloque par seccomp |
| `SIGALRM` | 14 | `alarm()` : souvent un anti-debugging (timeout d'analyse) |

Codes d'erreur libc (`errno`) frequents dans `strace` :

| errno | Nom | Signification |
|---|---|---|
| 1 | `EPERM` | Operation non permise |
| 2 | `ENOENT` | Fichier/repertoire inexistant |
| 5 | `EIO` | Erreur d'entree/sortie |
| 9 | `EBADF` | File descriptor invalide |
| 12 | `ENOMEM` | Memoire insuffisante |
| 13 | `EACCES` | Permission refusee |
| 14 | `EFAULT` | Pointeur invalide (adresse utilisateur non mappee) |
| 17 | `EEXIST` | Fichier existe deja |
| 22 | `EINVAL` | Argument invalide |
| 95 | `EOPNOTSUPP` | Operation non supportee |

---

## 8. <span style="color:#BD93F9">**Table ASCII**</span> utile au decodage mental

```text
Dec  Hex  Char    Dec  Hex  Char    Dec  Hex  Char    Dec  Hex  Char
 0   00   NUL      32  20   ' '      64  40   '@'      96  60   '`'
 9   09   TAB      33  21   '!'      65  41   'A'      97  61   'a'
10   0A   LF       34  22   '"'      66  42   'B'      98  62   'b'
13   0D   CR       48  30   '0'      90  5A   'Z'     122  7A   'z'
27   1B   ESC      57  39   '9'      91  5B   '['     123  7B   '{'
32   20   SPACE    58  3A   ':'      92  5C   '\\'    124  7C   '|'
```

Regles d'or :
- `'0'..'9'` = `0x30..0x39` ; `'A'..'Z'` = `0x41..0x5A` ; `'a'..'z'` = `0x61..0x7A`.
- `c ^ 0x20` convertit majuscule <-> minuscule (`0x41 ^ 0x20 = 0x61`).
- `c - 0x30` donne la valeur numerique d'un chiffre ; `c - 0x41 + 10` pour 'A'..'F' en hexadécimal.
- `0x00` = fin de chaine C ; `0x0A` = `\n` ; `0x0D` = `\r` ; `0x09` = tabulation.

---

## 9. <span style="color:#FFB86C">**Hexdump annote**</span> : lire un ELF a l'oeil nu

```text
00000000: 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00  |.ELF............|
00000010: 02 00 3e 00 01 00 00 00 20 11 40 00 00 00 00 00  |..>..... .@.....|
00000020: 40 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  |@...............|
00000030: 00 00 00 00 40 00 38 00 09 00 40 00 1d 00 1c 00  |....@.8...@.....|
```

Decodage champ par champ :
- `7f 45 4c 46` = `\x7fELF` : format ELF.
- `02` = ELFCLASS64 (64 bits) ; `01` = ELFDATA2LSB (little-endian) ; `01` = version EV_CURRENT.
- `02 00` = `e_type = ET_EXEC` (non-PIE ; `03 00` serait ET_DYN/PIE).
- `3e 00` = `e_machine = 62` (x86-64 ; `b7 00` = 183 = AArch64).
- `20 11 40 00 00 00 00 00` = `e_entry = 0x401120` (little-endian, octets inverses).
- `40 00 00 00 00 00 00 00` = `e_phoff = 0x40` (Program Headers juste apres l'en-tete).
- `40 00` = `e_ehsize = 64` ; `38 00` = `e_phentsize = 56` ; `09 00` = `e_phnum = 9` segments.
- `40 00` = `e_shentsize = 64` ; `1d 00` = `e_shnum = 29` sections ; `1c 00` = `e_shstrndx = 28`.

> [METHODE] Savoir decoder les 64 premiers octets a la main permet de determiner en 10 secondes l'architecture, l'endianness, PIE ou non, l'entree et la presence de la table des sections, sans meme disposer de `readelf`.
"""
