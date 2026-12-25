# -*- coding: utf-8 -*-
"""Methodologies pas a pas : du premier octet au rapport final."""

METHOD_CONTENT = r"""
## 1. <span style="color:#50FA7B">**Methode generale en 10 phases**</span> (entonnoir)

La reverse engineering n'est pas une suite de commandes magiques : c'est une <span style="color:#BD93F9">**demarche hypothesique**</span>. On part d'observations bon marche, on formule des hypotheses, puis on les valide par l'exécution ou la décompilation.

```text
Phase 1  : Cadrage legal et securite (droit, VM isolee, copie + hash)
Phase 2  : Reconnaissance statique legere (file, strings, hash, magic, entropie)
Phase 3  : Inventaire des formats et protections (readelf/dumpbin, checksec, imports)
Phase 4  : Cartographie (entrypoint, _start -> main, fonctions, sections, xrefs)
Phase 5  : Desassemblage / décompilation ciblee (Ghidra/IDA/r2, renommage, types)
Phase 6  : Analyse dynamique (strace, ltrace, GDB, Frida, capture reseau)
Phase 7  : Reconstruction d'algorithme (structures, constantes, crypto, protocole)
Phase 8  : Validation (reproduction, patch de test, solveur Z3/angr, fuzzing)
Phase 9  : Documentation (pseudocode commente, adresses, IOC, hypotheses, preuves)
Phase 10 : Remediation / partage responsable (correctif, advisory, CTI)
```

> [LEGAL] Avant toute execution, verifiez que vous disposez d'une autorisation explicite (logiciel propre, crackme, CTF, contrat de pentest/audit, echantillon de recherche partage dans un cadre legal). La reverse de logiciels tiers peut être restreinte par le droit d'auteur et les mesures techniques de protection (DMCA, directive UE 2009/24/CE).

---

## 2. <span style="color:#FFB86C">**Phase 1 — Cadrage et securite**</span>

1. Creer un repertoire de travail dedie et conserver l'original intact :

```bash
mkdir -p ~/labs/target01/{orig,work,traces,notes,dumps}
cp suspect.bin ~/labs/target01/orig/
cd ~/labs/target01
sha256sum orig/suspect.bin | tee notes/hash.txt
file -k orig/suspect.bin | tee notes/file.txt
```

2. Determiner le niveau d'isolement :
   - Binaire CTF inoffensif : `firejail --net=none ./target` ou `/home` isole suffit.
   - Binaire inconnu ou suspect : **VM QEMU/KVM avec snapshot propre**, reseau isole (`virbr99`), capture `tcpdump`, pas de dossier partage.
   - Malware actif : VM jetable + snapshot + analyse memoire (Volatility), aucune connexion a des comptes personnels.

3. Noter le contexte : OS cible, architecture, date d'obtention, source, taille, hash, protections. Un rapport sans hash ni version n'est pas reproductible.

---

## 3. <span style="color:#8BE9FD">**Phase 2 — Reconnaissance statique legere**</span>

```bash
TARGET=orig/suspect.bin

# Identite et format
file -k "$TARGET"
sha256sum "$TARGET"
stat "$TARGET"
binwalk "$TARGET" | tee notes/binwalk.txt

# Chaines : ASCII et UTF-16LE (Windows)
strings -a -t x -n 5 "$TARGET" > work/strings_ascii.txt
strings -a -el -t x -n 5 "$TARGET" > work/strings_utf16.txt
rg -i 'http|https|\.com|\.onion|password|token|key|admin|flag\{|/bin/sh|cmd\.exe|CreateRemote' work/strings_*.txt

# Entropie par section (binwalk -E ou r2)
binwalk -E "$TARGET"
r2 -qc 'i~entropy,arch,bits,type,canary,nx,pic,relro,strip' "$TARGET"
```

Questions a resoudre a ce stade :
- Quel format ? ELF / PE / Mach-O / archive / firmware / script / polyglot ?
- Quelle architecture et quelle endianness ?
- Est-ce strippe ? Statique ou dynamique ? Packer detecte (UPX0, .vmp0, entropie > 7.5, imports quasi vides) ?
- Quels indices textuels : messages d'erreur, noms de fonctions, URLs, clefs, chemins, noms de bibliotheques ?

> [ASTUCE] `strings` sur un fichier compresse/chiffre ne renvoie rien : c'est deja une information (emballage ou chiffrement). Passez a l'entropie et a `binwalk`.

---

## 4. <span style="color:#FFB86C">**Phase 3 — En-tetes, imports et protections**</span>

### Cas ELF

```bash
readelf -hW "$TARGET" | tee notes/elf_header.txt
readelf -lW "$TARGET" | tee notes/elf_segments.txt
readelf -SW "$TARGET" | tee notes/elf_sections.txt
readelf -dW "$TARGET" | tee notes/elf_dynamic.txt
readelf -rW "$TARGET" | head -60
nm -C "$TARGET" 2>/dev/null | head -80
nm -D --defined-only "$TARGET"
checksec --file="$TARGET"
```

### Cas PE

```bash
dumpbin /all "$TARGET" > notes/pe_all.txt
dumpbin /imports "$TARGET" | tee notes/pe_imports.txt
dumpbin /exports "$TARGET" | tee notes/pe_exports.txt
dumpbin /sections "$TARGET" | tee notes/pe_sections.txt
pefile -h 2>/dev/null || python -c "import pefile; pefile.PE('$TARGET').dump_info()"
 Die "$TARGET"   # Detect It Easy
```

### Interpretation rapide des imports

| Import observé | Hypothese |
|---|---|
| `socket, connect, recv, send` | Communication reseau, C2, reverse shell |
| `CreateRemoteThread, VirtualAllocEx, WriteProcessMemory` | Injection de code / DLL |
| `RegSetValueEx, CreateService, shell32!ShellExecute` | Persistance / execution |
| `CryptEncrypt, EVP_EncryptUpdate, AESENC` | Chiffrement (ransomware, config chiffree, DRM) |
| `ptrace, getrandom, fork, execve` | Anti-debug, entropie, daemonisation (Linux) |
| `GetTickCount, rdtsc, IsDebuggerPresent` | Anti-analysis / timing |
| `LoadLibraryA + GetProcAddress` | Resolution dynamique (obfuscation/packer) |

---

## 5. <span style="color:#50FA7B">**Phase 4 — Cartographie du code**</span>

### 5.1 Trouver `main` sans symboles (ELF)

```bash
# 1) Via xrefs vers __libc_start_main
r2 -q -AA -c 'axt @ sym.__libc_start_main; pdf @ entry0' "$TARGET"

# 2) Dans GDB : break sur __libc_start_main, terminer l'initialisation
gdb -q "$TARGET"
(gdb) b __libc_start_main
(gdb) run
(gdb) finish          # revient souvent juste apres l'entree de main
(gdb) x/20i $pc-32
```

Dans `_start` (x86-64 System V), le premier argument de `__libc_start_main` (`RDI`) est le pointeur vers `main` :

```asm
xor ebp, ebp
mov r9, rdx
pop rsi              ; argc
mov rdx, rsp         ; argv
and rsp, 0xfffffffffffffff0
push rax
push rsp
lea r8, [rip+...]    ; fini
lea r7, [rip+...]    ; init
lea rdi, [rip+...]   ; main  <-- ADRESSE DE MAIN
call __libc_start_main
```

### 5.2 Remplir le programme (Ghidra / IDA)

1. Importer le binaire, lancer `Auto Analysis`.
2. Aller a l'entrypoint, suivre `_start` -> `__libc_start_main` -> `main`, renommer `main` (`N` dans IDA / Ghidra).
3. Ouvrir la vue `Strings` (`Shift+F12`) et lister les xrefs de chaque chaine interessante : une chaine « Invalid serial » mene directement au chemin d'echec du check.
4. Renommer chaque fonction selon son role (`sub_401230` -> `verify_serial`), documenter les prototypes (`Y` / `Set Function Signature`), créer les structures et enums.
5. Utiliser le graphe de flot (`agf` / Function Graph) pour repérer boucles, conditions, switch et blocs morts.

```bash
# r2 : lister les fonctions, les chaines et leurs xrefs
r2 -q -AA -c 'afl; iz; axt @ 0x402008; agf @ main' "$TARGET"
```

---

## 6. <span style="color:#BD93F9">**Phase 5 — Decompilation ciblee et reconstruction de types**</span>

Le pseudo-C n'est jamais la verite : c'est une <span style="color:#FFB86C">**reconstruction**</span> qui peut se tromper sur les types, les conventions d'appel, les structures et les appels indirects. Toujours croiser avec le desassemblage.

Checklist de qualite de décompilation :
- Corriger les prototypes d'appels (nombre et types d'arguments) : un `int` au lieu d'un `size_t` change toute l'arithmetique.
- Reconstruire les structures a partir des acces `[reg+offset]` (regrouper les offsets coherents, respecter l'alignement et le padding).
- Identifier les enums (valeurs de type, codes d'erreur, flags d'options) pour rendre les comparaisons lisibles.
- Demangler les noms C++ (`nm -C`, `c++filt`) et reconstruire les vtables.
- Repérer les constantes cryptographiques (`FindCrypt`, `signsrch`, recherche des S-box AES : `0x63 0x7c 0x77 0x7b...`, constantes SHA/MD5/CRC).
- Distinguer les variables de pile, globaux et champs d'objets.

Exemple de progression de lecture :

```c
// Avant (brut)
int sub_401230(char *a1, char *a2) {
  int v3; size_t v4; char v5[32];
  v4 = strlen(a1);
  if (v4 > 31) return 0;
  strcpy(v5, a1);
  return strcmp(v5, a2) == 0;
}

// Apres (renomme et documente)
/* Verifie que le pseudo-argument utilisateur, tronque a 32 octets,
   correspond au serial attendu. Vulnerable au stack buffer overflow
   si strlen(a1) > 31 mais la copie utilise strcpy sans borne. */
int verify_serial(const char *user, const char *serial) { ... }
```

---

## 7. <span style="color:#8BE9FD">**Phase 6 — Analyse dynamique**</span>

### 7.1 Traces systeme et bibliotheque

```bash
# Trace filesystem + reseau + processus
strace -f -tt -s 256 -e trace=%file,%network,%process,%signal -o traces/strace.log ./target arg1

# Trace des appels libc (comparaisons, allocations)
ltrace -f -C -s 200 -o traces/ltrace.log ./target arg1

# Filtrer rapidement
rg -i 'openat|connect|recvfrom|execve|ptrace|getrandom' traces/strace.log
rg -i 'strcmp|strncmp|memcmp|malloc|EVP_|crypt' traces/ltrace.log
```

### 7.2 Debogage pas a pas avec GDB / pwndbg

```bash
gdb -q ./target
(gdb) b main
(gdb) run <entree_test>
(gdb) disas /m main                 # desassemblage avec lignes source si disponibles
(gdb) stepi                         # 1 instruction machine
(gdb) nexti                         # 1 instruction sans entrer dans call
(gdb) finish                        # jusqu'au retour de la fonction courante
(gdb) info registers                # tous les registres
(gdb) x/16gx $rsp                   # 16 qwords sur la pile
(gdb) x/s $rdi                      # chaine pointee par RDI (1er argument SysV)
(gdb) b *0x401234                   # breakpoint sur une adresse
(gdb) watch *(int*)0x404040         # breakpoint sur ecriture d'une globale
(gdb) set *(char*)0x401234 = 0x90   # patch en memoire (NOP)
(gdb) continue
```

Sous **pwndbg**, `context` affiche en continu code + registres + pile + backtrace ; `heap chunks`, `canary`, `rop`, `cyclic` accelerent l'analyse de vulnerabilites.

### 7.3 Instrumentation avec Frida (voir les donnees en clair)

```javascript
// hook.js — tracer strcmp et malloc en temps reel
'use strict';

function readCString(ptr) {
  try { return ptr.readUtf8String(); } catch (e) { return '<invalid>'; }
}

Interceptor.attach(Module.findExportByName(null, 'strcmp'), {
  onEnter(args) {
    this.a = readCString(args[0]);
    this.b = readCString(args[1]);
    console.log('[strcmp] a=' + this.a + ' | b=' + this.b);
  },
  onLeave(retval) {
    console.log('[strcmp] retour=' + retval.toInt32());
  }
});

Interceptor.attach(Module.findExportByName(null, 'recv'), {
  onLeave(retval) {
    if (retval.toInt32() > 0) console.log('[recv] ' + readCString(this.args[1]));
  }
});
```

```bash
frida -f ./target -l hook.js --no-pause
```

> [ASTUCE] Intercepter `SSL_read`/`SSL_write` ou `EVP_DecryptUpdate`/`EVP_EncryptUpdate` avec Frida donne accés aux donnees **avant chiffrement** et **apres dechiffrement**, sans avoir a casser le chiffrement.

---

## 8. <span style="color:#FF5555">**Phase 7 — Cas pratique : analyser un check de licence**</span>

Scenarios typique : un programme lit `argv[1]` (nom) et `argv[2]` (serial), puis affiche « OK » ou « Invalid serial ».

### Etape 8.1 — Localiser le point de decision

```bash
strings -a -t x ./crackme | grep -i 'invalid\|ok\|serial'
r2 -q -AA -c 'iz~Invalid; axt @ 0x40200a' ./crackme
```

La xref vers « Invalid serial » mene au bloc d'echec. Remonter les xrefs (`axt` / `X`) jusqu'au `cmp`/`test` qui determine le branchement : c'est la condition de validation.

### Etape 8.2 — Lire l'algorithme

Exemple de pseudo-C reconstruit (attention aux types !) :

```c
uint32_t h = 0x811c9dc5;                 // FNV-1a offset basis
for (size_t i = 0; i < strlen(name); i++) {
    h ^= (uint8_t)name[i];
    h *= 0x01000193;                     // FNV prime
}
char expected[16];
snprintf(expected, sizeof(expected), "%08X-%04X", h >> 16, h & 0xFFFF);
if (strcmp(serial, expected) == 0) puts("OK");
```

### Etape 8.3 — Resoudre (deux methodes)

1. **Execution / décompilation** : avec un nom donne, poser un breakpoint juste avant `strcmp` et lire `RSI` (`x/s $rsi`) : c'est le serial attendu.
2. **Symbolique (Z3)** : si l'algorithme est une equation sur l'entree, ecrire les contraintes :

```python
from z3 import *
# Exemple : trouver x (32 bits) tel que (x ^ 0x5A3C) * 0x01000193 == 0xDEADBEEF
x = BitVec('x', 32)
s = Solver()
s.add((x ^ 0x5A3C) * 0x01000193 == 0xDEADBEEF)
print(s.check(), hex(s.model()[x].as_long()))
```

> [LEGAL] Ces techniques sont legimes sur crackmes pedagogiques, vos propres logiciels ou with autorisation ecrite. Le contournement de DRM ou de licences commerciales sans autorisation est interdit dans de nombreuses juridictions.

---

## 9. <span style="color:#8BE9FD">**Phase 7 (bis) — Recherche de vulnerabilites et exploitation en lab**</span>

### 9.1 Identifier une corruption de pile

```bash
# Compiler un lab volontairement vulnerable
cat > vuln.c <<'EOF'
#include <stdio.h>
#include <string.h>
void vuln(char *s) { char buf[64]; strcpy(buf, s); printf("%s\n", buf); }
int main(int argc, char **argv) { if (argc > 1) vuln(argv[1]); return 0; }
EOF
gcc -O0 -g -no-pie -fno-stack-protector -z norelro -o vuln vuln.c
checksec --file=./vuln

# Trouver l'offset jusqu'au retour avec pwntools
python -c "from pwn import *; p = process('./vuln'); p.sendline(cyclic(200)); p.wait()"
# Astuce : lire $rsp / $pc dans dmesg ou coredumpctl, puis :
python -c "from pwn import *; print(cyclic_find(0x616161...))"
```

### 9.2 Chaine d'exploitation type (ret2libc / ROP, ASLR active)

```text
1. Fuite d'adresse (info leak) -> calculer slide libc = adresse_libc - offset_libc
2. Calculer adresses : system = slide + offset_system ; "/bin/sh" = slide + offset_binsh
3. Gadget `pop rdi ; ret` = slide + offset_gadget
4. Payload : padding(N) + p64(pop_rdi) + p64(binsh) + p64(system)
   (alignement de la pile : ajouter un `ret` si necessary avant l'appel a system)
5. Test en lab, verification d'un shell interactif
```

```python
from pwn import *
context.arch = 'amd64'
elf = ELF('./vuln')
libc = ELF('/usr/lib/libc.so.6')
io = process('./vuln')
# ... etape de leak ...
libc.address = leak - libc.symbols['puts']
rop = ROP(libc)
rop.call('system', [next(libc.search(b'/bin/sh'))])
io.sendline(b'A' * offset + rop.chain())
io.interactive()
```

### 9.3 Fuzzing pour decouvrir le crash

```bash
mkdir -p fuzz/in fuzz/out
printf 'AAAA' > fuzz/in/seed1
afl-fuzz -i fuzz/in -o fuzz/out -- ./vuln @@
# Tri des crashes :
gdb -q ./vuln -ex 'run $(cat fuzz/out/default/crashes/id:...)' -ex 'bt' -ex 'info registers'
```

---

## 10. <span style="color:#50FA7B">**Methode d'analyse de malware (lab isole)**</span>

```text
1. Ne jamais executer sur l'hote. VM isolee, snapshot propre, reseau coupe ou fake DNS.
2. Statique : hash, file, strings (ASCII + UTF-16), imports/exports, sections, entropie,
   signatures YARA, resources PE, overlay, configuration chiffree.
3. Desassemblage : trouver l'entrypoint, le stub de dechiffrement, les API de persistance,
   d'injection, de C2, de chiffrement ; extraire les IOC (URLs, IP, domaines, mutex, chemins).
4. Dynamique : strace/API monitor, capture pcap, monitoring fichiers/registre (Procmon),
   dump memoire apres decryption (Volatility / x64dbg Scylla / Frida).
5. Unpacking : breakpoint sur VirtualAlloc/mprotect/WriteProcessMemory -> OEP -> dump -> IAT.
6. Reconstruction de la configuration : XOR/Base64/RC4/AES avec cle typiquement dans le binaire
   ou derivee d'un identifiant machine.
7. Detection : ecrire une regle YARA, des IOC Sigma/Suricata, documenter la TTP (MITRE ATT&CK).
8. Nettoyage : revert snapshot, archiver l'echantillon et les notes dans un coffre chiffre.
```

Regle YARA minimaliste d'exemple :

```yara
rule RVS_Suspicious_Loader {
    meta:
        description = "Detection pedagogique : chargeur avec injection"
        author = "hackers tchad"
    strings:
        $mz      = { 4D 5A }
        $api1    = "VirtualAllocEx" ascii
        $api2    = "CreateRemoteThread" ascii
        $mutex   = "Global\\RVS_Lab_Mutex" wide
    condition:
        $mz at 0 and $api1 and $api2 and $mutex
}
```

---

## 11. <span style="color:#FFB86C">**Methode d'analyse de firmware / embarque**</span>

```bash
# 1. Identifier les blocs
binwalk firmware.bin
binwalk -E firmware.bin

# 2. Extraire recursivement
mkdir extracted && cd extracted
binwalk -Me ../firmware.bin

# 3. Explorer le systeme de fichiers extrait (SquashFS, CPIO, JFFS2, ext4)
find . -maxdepth 3 -type f | head -60
file ./bin/busybox ./usr/sbin/httpd

# 4. Identifier l'architecture de l'executable cible
readelf -h ./usr/sbin/httpd     # ARM / MIPS / PowerPC / x86
checksec --file=./usr/sbin/httpd

# 5. Emuler avec QEMU user-mode (si userspace seul) ou system-mode (firmware complet)
qemu-arm -L ./ ./bin/busybox
qemu-mipsel -L ./ ./usr/sbin/httpd

# 6. Analyser dans Ghidra avec le bon profil (ARM:LE:32:v7 / MIPS:LE:32:generic)
# 7. Points d'interet : mots de passe en dur, commandes systeme (system(), popen()),
#    parsing de requetes HTTP (formulaire CGI), mise a jour de firmware, ports ouverts.
```

---

## 12. <span style="color:#BD93F9">**Methode par plateforme**</span>

### 12.1 Android (APK / DEX / .so)

```bash
# Statique
unzip -l app.apk
aapt2 dump badging app.apk
apktool d app.apk -o apk_out
jadx -d java_out app.apk
rg -i 'secret|password|api_key|http' java_out/

# Natif
find apk_out/lib -name '*.so'
readelf -h apk_out/lib/arm64-v8a/libnative.so
ghidraRun   # importer le .so avec profil AArch64

# Dynamique (emulateur dedie + frida-server)
adb install app.apk
frida-ps -U
frida -U -f com.example.app -l hook_java.js --no-pause
```

Script Frida Java minimal :

```javascript
Java.perform(function () {
  var Activity = Java.use('android.app.Activity');
  Activity.onCreate.implementation = function (bundle) {
    console.log('[onCreate] ' + this.getClass().getName());
    return this.onCreate(bundle);
  };
  var StringCipher = Java.use('javax.crypto.Cipher');
  StringCipher.doFinal.overload('[B').implementation = function (data) {
    var out = this.doFinal(data);
    console.log('[Cipher.doFinal] in=' + byteToHex(data) + ' out=' + byteToHex(out));
    return out;
  };
});
```

### 12.2 .NET (C# / CIL)

```bash
ilspycmd target.dll -o out_cs          # décompilation C#
ilspycmd -il target.dll > out.il        # CIL brut
monodis target.exe > out.il
# Sous VM Windows : dnSpy (debogage + edit-and-continue), de4dot pour deobfuscation
```

Points clefs : metadonnees (`#Strings`, `#US`, `#Blob`, `#GUID`), `ldstr`, `callvirt`, `newobj`, réflection (`Assembly.Load`, `Type.GetMethod`), P/Invoke (`DllImport`), configuration dans `app.config` ou ressources embarquees.

### 12.3 Java (JVM)

```bash
jar tf app.jar
javap -c -p -constants -cp app.jar com.example.Main
java -jar cfr.jar app.jar --outputdir cfr_out
```

Points clefs : constant pool, `invokedynamic` (lambdas), réflection, `ClassLoader.defineClass` (classes chargees dynamiquement), obfuscateurs (ProGuard, Allatori, ZKM).

### 12.4 Python (bytecode .pyc)

```bash
python -m py_compile script.py           # generer un .pyc pour experimenter
python -m dis script.py                  # lire le bytecode CPython
pycdc script.pyc                         # décompilation (selon version Python)
xxd -l 16 script.pyc                     # magic de version (ex. 0x0DF3 = Python 3.11)
```

Points clefs : `LOAD_CONST`, `LOAD_GLOBAL`, `CALL`, `BINARY_OP`, `MAKE_FUNCTION`, `import` dynamique (`__import__`, `importlib`), `marshal`, `exec`/`eval` de chaines chiffrees.

### 12.5 WebAssembly (.wasm)

```bash
wasm-objdump -x module.wasm             # sections : Type, Import, Function, Memory, Export, Code, Data
wasm2wat module.wasm -o module.wat      # texte WAT lisible
wasm-tools validate module.wasm
wasm-interp module.wasm --run-all-exports
```

Points clefs : machine a pile (`local.get`, `i32.add`, `i32.load`, `call_indirect`), memoire lineaire unique vue comme un tableau d'octets, imports depuis l'hote (JS) = surface d'interaction a analyser.

---

## 13. <span style="color:#FF5555">**Patching**</span> : modifier un binaire proprement

### 13.1 Regles d'or

1. Toujours travailler sur une **copie**, jamais sur l'original (`cp orig/target work/target_patched`).
2. Verifier la taille des instructions ecrasees : un `jmp rel32` fait 5 octets sur x86-64 ; un `jmp short` fait 2 ; un `nop` fait 1 (`0x90`). Ecraser moins ou plus que la taille exacte corrompt l'instruction suivante.
3. Verifier les droits de la section cible : .text est en r-x ; un patch en memoire exige `mprotect`/`VirtualProtect` (ou un patch sur disque).
4. Recalculer les deplacements relatifs (`rel32 = cible - (adresse_instruction + taille_instruction)`).
5. Si le binaire est signe (Authenticode/GPG) ou possede un checksum PE, la signature devient invalide.
6. Documenter chaque octet modifie (offset fichier, VA, avant/apres) pour pouvoir revenir en arriere.

### 13.2 Patchs courants avec radare2

```bash
r2 -w ./target
[0x401000]> aa
[0x401000]> pd 5 @ 0x401234          # voir les instructions et leurs tailles
[0x401000]> wx 90 @ 0x401234         # NOP sur 1 octet
[0x401000]> wa jmp 0x401260 @ 0x401234  # assembler un saut (taille calculee)
[0x401000]> wa mov eax, 1 @ 0x401240
[0x401000]> q!
```

### 13.3 Patch avec GDB (en memoire, pour tester avant d'ecrire sur disque)

```text
(gdb) set {unsigned char}0x401234 = 0x90
(gdb) x/5i 0x401230
(gdb) continue
```

### 13.4 Code cave

Si vous devez inserer une routine plus longue que l'espace disponible, cherchez une zone inutilisee de `0x90` ou `0x00` dans une section executable (code cave), ecrivez-y votre code, puis remplacez 5 octets au point d'entree par `jmp <cave>` ; terminez la cave par un `jmp <retour>`.

---

## 14. <span style="color:#8BE9FD">**Reverse de protocole reseau**</span>

```text
1. Isoler le binaire en VM avec reseau controle ; capturer avec tcpdump/Wireshark.
2. Identifier couche transport (TCP/UDP/HTTP/TLS) et ports.
3. Si TLS : interposer un proxy MITM (mitmproxy/Burp) ou hooked SSL_read/SSL_write (Frida).
4. Découper les messages : separators, prefixes de longueur, magic, type, sequence, checksum.
5. Identifier l'endianness des champs entiers (souvent big-endian « network byte order »).
6. Ecrire un parseur Python (construct / struct) puis un client de test rejouant un message modifie.
7. Observer la reponse du serveur pour confirmer le role de chaque champ.
```

Exemple de parseur Python avec `struct` :

```python
import struct
# En-tete hypothetique : magic(4) | version(2, BE) | type(1) | length(4, LE)
magic, version, mtype, length = struct.unpack('<4sHBI', data[:11])
assert magic == b'RVS\x00'
payload = data[11:11 + length]
```

---

## 15. <span style="color:#50FA7B">**Deobfuscation et simplification**</span>

Face a un binaire obfusque (OLLVM, VMProtect, stack strings, constantes chiffrees) :

| Technique d'obfuscation | Signature | Contre-methode |
|---|---|---|
| Control Flow Flattening (OLLVM `-fla`) | Grand switch avec variable d'etat, blocs tous dans le meme dispatcher | Reconstituer les arcs du CFG (Triton/angr/deflat), tracer les transitions |
| Stack strings | Suites de `mov [rsp+i], imm8` puis lecture comme chaine | Breakpoint sur l'utilisation de la chaine, dump memoire apres construction, script de reconstruction |
| Constantes chiffrees / `xor` | Boucles XOR/ADD sur table de bytes | Executer la routine dans Unicorn ou Frida et recuperer la table en clair |
| Substitution arithmetique (`x+5` -> `x-(-5)`, `mov eax,0` -> `xor`) | Instructions redondantes | Passes de simplification (angr, Ghidra, compilation inverse) |
| Virtualisation (VMProtect/Themida) | Boucle fetch-dispatch + handlers + bytecode | Identifier le dispatch, decoder l'ISA custom, ou tracer dynamiquement les entrees/sorties |
| Dead code / opaque predicates | Conditions toujours vraies/fausses (ex. `x*x+x` toujours pair) | Analyse symbolique ou execution concrete des branches |

> [METHODE] Face a l'obfuscation, ne cherchez pas a tout deobfusquer : identifiez les **frontieres fonctionnelles** (entrees/sorties, appels systeme/API, comparaisons) et traitez la couche intermediaire comme une boite noire instrumentee.

---

## 16. <span style="color:#BD93F9">**Rapport de reverse engineering (modele)**</span>

Un bon rapport est reproductible et actionnable :

```text
1. Résumé exécutif : objectif, conclusion, impact, recommandation (1 page).
2. Périmètre et contexte : nom, SHA-256, taille, version, architecture, date, autorisation.
3. Environnement : OS, outils + versions, réglages (ASLR, VM, capture).
4. Reconnaissance : format, sections, imports, protections (checksec), entropie, IOC.
5. Analyse fonctionnelle : fonctions clés (adresses, pseudocode commenté), structures,
   constantes, algorithmes, flux de contrôle, schéma (CFG / diagramme de flux).
6. Analyse dynamique : traces pertinentes (extraits), observations réseau/fichiers, preuves.
7. Vulnérabilités / faiblesses (si applicable) : CWE, CVSS, étape de reproduction en lab, PoC.
8. Recommandations : correctifs (code, compilation, configuration), règles de détection YARA/Sigma.
9. Annexes : commandes complètes, hashs, scripts, références, limitations et hypothèses non validées.
```

> [ASTUCE] Ecrivez votre journal d'analyse **pendant** le travail, pas apres : les hypotheses abandonnees et les commandes qui ont echoue expliquent souvent pourquoi la bonne piste a ete trouvee.
"""
