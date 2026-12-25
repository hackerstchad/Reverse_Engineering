# -*- coding: utf-8 -*-
"""Guide Arch Linux detaille pour le laboratoire de reverse engineering."""

ARCH_CONTENT = r"""
## 1. Pourquoi <span style="color:#FFB86C">**Arch Linux**</span> pour la reverse engineering

Arch Linux est un choix excelent pour un laboratoire de reverse engineering et de recherche en securite pour plusieurs raisons concretes :

- <span style="color:#50FA7B">**Rolling release**</span> : les versions de GCC, Clang, GDB, Linux, Ghidra, radare2, QEMU et Python sont recentes, ce qui evite de lutter contre des outils obsletes face a des binaires modernes (CET, AVX-512, Rust, Go, glibc recente).
- <span style="color:#8BE9FD">**Transparence**</span> : pas de patches proprietaires caches ; le noyau, la libc et les paquets sont proches des sources amont, ce qui facilite la correspondance entre le code observe et la documentation officielle.
- <span style="color:#BD93F9">**Contrôle total**</span> : vous choisissez le noyau (`linux`, `linux-lts`, `linux-hardened`, `linux-zen`), ses options de compilation (`/etc/makepkg.conf`, `/proc/config.gz`), les protections actives et les outils installes.
- <span style="color:#FFB86C">**Toolchain complète**</span> : `base-devel`, `clang/llvm`, `nasm`, `gdb`, `binutils`, `cmake`, `meson`, `pkgconf`, `zig`, `mingw-w64` disponibles directement via `pacman`, avec `AUR` (yay/paru) pour Ghidra, checksec, binwalk, apktool, jadx, pwndbg, GEF, etc.
- <span style="color:#50FA7B">**Reproductibilité**</span> : un `PKGBUILD` ou une liste de paquets (`pacman -Qqe > pkglist.txt`) documente exactement votre environnement ; un rapport de reverse est ainsi reproductible.

> [ATTENTION] Arch Linux n'est pas recommandee comme unique machine de travail pour analyser des malwares actifs. Utilisez une <span style="color:#FF5555">**VM isolee**</span> (QEMU/KVM + libvirt) avec snapshots, sans partage de dossiers et avec reseau coupe ou NAT filtre. Le systeme hote sert d'atelier d'analyse ; la VM malware est jetable.

---

## 2. Installation pas a pas d'<span style="color:#FFB86C">**Arch Linux**</span> (UEFI, x86-64)

Cette procedure part d'un disque vierge (par ex. `/dev/vda` en VM QEMU, `/dev/nvme0n1` sur machine physique). **Verifiez deux fois le nom du disque** : une erreur de `dd` ou de `mkfs` efface irreversiblement les donnees.

### Etape 2.1 — Verifier le mode de demarrage et le clavier

```bash
# Confirmer UEFI (doit afficher 'UEFI' et non 'BIOS')
ls /sys/firmware/efi/efivars

# Verifier l'horloge (indispensable pour TLS, journaux et signature des paquets)
timedatectl set-ntp true
timedatectl status

# Charger une disposition de clavier (francais si besoin)
loadkeys fr
```

### Etape 2.2 — Partitionner avec <span style="color:#8BE9FD">**fdisk**</span> (GPT + EFI + SWAP + Root)

```bash
fdisk -l                       # Repérer le disque cible, ex. /dev/vda
fdisk /dev/vda
# Dans fdisk :
#   g        -> creer une nouvelle table GPT
#   n  1  +1G  -> partition 1 : EFI System (type 1)
#   n  2  +4G  -> partition 2 : Linux swap (type 19)
#   n  3       -> partition 3 : root (prend tout l'espace restant, type 23 Linux root x86-64)
#   t  1  1    -> type EFI System pour la partition 1
#   t  2  19   -> type Linux swap pour la partition 2
#   p          -> verifier la table
#   w          -> ecrire et quitter
```

Mise en forme :

```bash
mkfs.fat -F32 /dev/vda1        # Partition EFI (FAT32)
mkswap /dev/vda2               # Swap
swapon /dev/vda2
mkfs.ext4 /dev/vda3            # Root ext4 (ou btrfs selon preference)
mount /dev/vda3 /mnt
mount --mkdir /dev/vda1 /mnt/boot
```

> [ASTUCE] Pour un lab dedie aux binaires, un `/home` ou `/var/lib/libvirt` separe en btrfs ou ext4 avec snapshots facilite le retour a un etat propre. Sur VM, les snapshots libvirt (`virsh snapshot-*`) suffisent generalement.

### Etape 2.3 — Installer le systeme de base avec <span style="color:#50FA7B">**pacstrap**</span>

```bash
pacstrap -K /mnt base base-devel linux linux-firmware linux-headers \
    nano vim git sudo bash-completion man-db man-pages \
    networkmanager systemd-resolved openssh
```

- `base` : systeme minimal (coreutils, glibc, bash, pacman, systemd...).
- `base-devel` : **indispensable** pour compiler et pour `makepkg`/AUR (gcc, g++, make, binutils, pkgconf, fakeroot...).
- `linux-headers` : necessaire pour compiler des modules noyau, DKMS, outils eBPF ou drivers de test.
- `networkmanager` : gestion simple du reseau en VM (ou `systemd-networkd` sur serveur).

### Etape 2.4 — Generer <span style="color:#8BE9FD">**fstab**</span> et entrer en chroot

```bash
genfstab -U /mnt >> /mnt/etc/fstab
cat /mnt/etc/fstab             # Verifier les UUID et les options

arch-chroot /mnt
```

Configuration de base dans le chroot :

```bash
# Fuseau horaire
ln -sf /usr/share/zoneinfo/Africa/Ndjamena /etc/localtime
hwclock --systohc

# Langue (UTF-8 obligatoire pour les outils et les scripts)
nano /etc/locale.gen           # debloquer en_US.UTF-8 UTF-8 et fr_FR.UTF-8 UTF-8
locale-gen
echo "LANG=en_US.UTF-8" > /etc/locale.conf
echo "KEYMAP=fr" > /etc/vconsole.conf

# Nom d'hote et reseau
echo "rvs-lab" > /etc/hostname
cat > /etc/hosts <<'EOF'
127.0.0.1   localhost
::1         localhost
127.0.1.1   rvs-lab.localdomain rvs-lab
EOF

systemctl enable NetworkManager
systemctl enable systemd-resolved
```

### Etape 2.5 — Utilisateur, sudo et <span style="color:#FFB86C">**bootloader UEFI**</span>

```bash
passwd                         # Mot de passe root
useradd -m -G wheel -s /bin/bash analyst
passwd analyst
EDITOR=nano visudo             # Debloquer : %wheel ALL=(ALL:ALL) ALL
```

Installer systemd-boot :

```bash
bootctl install
cat > /boot/loader/loader.conf <<'EOF'
default  arch.conf
timeout  4
console-mode max
editor   no
EOF

cat > /boot/loader/entries/arch.conf <<'EOF'
title   Arch Linux (RVS Lab)
linux   /vmlinuz-linux
initrd  /initramfs-linux.img
options root=UUID=<UUID_DE_VDA3> rw
EOF

# Obtenir l'UUID :
blkid /dev/vda3
```

> [IMPORTANT] Remplacez `<UUID_DE_VDA3>` par l'UUID reel affiche par `blkid`. Une erreur ici empeche le demarrage ; verifiez avec `bootctl status` et `cat /boot/loader/entries/arch.conf` avant de redemarrer.

Quitter et redemarrer :

```bash
exit
umount -R /mnt
reboot
```

---

## 3. <span style="color:#50FA7B">**Pacman**</span> : maitrise complete du gestionnaire de paquets

`pacman` est le coeur de l'administration Arch. En reverse, vous l'utiliserez quotidiennement pour installer les outils, verifier les fichiers modifies par un incident et maintenir la toolchain.

### 3.1 Commandes essentielles

```bash
sudo pacman -Syu                 # Synchroniser les bases et mettre a jour tout le systeme
sudo pacman -S paquet1 paquet2   # Installer
sudo pacman -R paquet            # Desinstaller (garder les dependances)
sudo pacman -Rns paquet          # Desinstaller avec dependances orphelines et configs
sudo pacman -Ss mot-cle          # Rechercher dans les dépôts
pacman -Q                        # Liste des paquets installes
pacman -Qe                       # Paquets installes explicitement
pacman -Qqe > ~/pkglist.txt      # Sauvegarde de l'environnement (reproductibilite)
sudo pacman -Qdt                 # Dependances orphelines
pacman -Ql paquet                # Fichiers fournis par un paquet
pacman -Qo /usr/bin/gdb          # Quel paquet fournit ce fichier ?
pacman -Qkk paquet               # Verifier l'integrite des fichiers d'un paquet (tailles/hashes)
pacman -Si paquet                # Informations détaillées depuis les dépôts
pacman -Qi paquet                # Informations du paquet installe (version, date, URL)
pacman -Sw paquet                # Telecharger sans installer (cache /var/cache/pacman/pkg)
sudo pacman -Scc                 # Nettoyer le cache (attention : plus de downgrade facile)
sudo pacman -U paquet.pkg.tar.zst # Installer un paquet local / downgrade
```

### 3.2 Verifier l'integrite du systeme apres une analyse de malware

```bash
# Comparer les tailles/hashes des fichiers installes (utile pour detecter un binaire remplace)
sudo pacman -Qkk | grep -v ': 0 altered files'

# Lister les fichiers modifies recemment dans /usr, /etc, /boot
find /usr /etc /boot -type f -mmin -60 -printf '%TY-%Tm-%Td %TH:%TM %p\n' | sort

# Verifier les permissions SUID/SGID (elevation de privilege)
find / -perm /6000 -type f -exec ls -la {} \; 2>/dev/null
```

### 3.3 <span style="color:#BD93F9">**AUR**</span> (Arch User Repository)

L'AUR contient des `PKGBUILD` (scripts de compilation) soumis par la communaute : Ghidra, checksec, binwalk, pwndbg, apktool, jadx, etc.

```bash
# Installer yay (helper AUR) depuis base-devel
git clone https://aur.archlinux.org/yay.git
cd yay && makepkg -si

# Rechercher et installer depuis l'AUR (TOUJOURS lire le PKGBUILD avant)
yay -Ss ghidra
yay -S ghidra checksec binwalk pwndbg apktool jadx
yay -S --noconfirm --needed - < pkglist.txt   # restauration d'un environnement
```

> [ATTENTION] Un `PKGBUILD` est du code shell execute avec vos privileges. Avant `makepkg -si`, lisez `PKGBUILD` et `.install` pour verifier les URL, les commandes `curl | bash`, les scripts `post_install` et les privileges demandes. Ne jamais lancer `yay` en root.

---

## 4. Installer la <span style="color:#FFB86C">**toolchain de reverse**</span> sur Arch Linux

### 4.1 Socle systeme et compilation

```bash
sudo pacman -Syu --needed \
  base-devel clang llvm lldb gdb nasm yasm cmake meson ninja pkgconf \
  git python python-pip python-setuptools ruby go rust zig \
  binutils strace ltrace valgrind perf psmisc lsof tcpdump wireshark-qt \
  file binwalk yara qemu qemu-user-static qemu-user-binfmt libvirt virt-manager \
  openbsd-netcat socat openssl jq ripgrep fd xxd
```

### 4.2 Outils Python (virtualenv dedie pour ne pas polluer le systeme)

```bash
python -m venv ~/rvs-venv
source ~/rvs-venv/bin/activate
pip install --upgrade pip
pip install pwntools capstone keystone-engine unicorn \
            angr z3-solver r2pipe lief pefile pyelftools \
            frida-tools ropper ROPgadget volatility3 \
            yara-python construct scapy pycryptodome \
            importlib_metadata keystone

# Verification rapide
python -c "import pwn, capstone, angr, z3, lief, pefile, frida; print('OK toolchain Python')"
```

> [ASTUCE] Garder la toolchain Python dans un `venv` permet defixer des versions exactes pour un projet de recherche (`pip freeze > requirements.txt`) et d'eviter les conflits entre paquets systeme et pip (PEP 668 sur Arch).

### 4.3 Desassembleurs, decompilateurs et debogueurs

```bash
# Depots officiels / AUR
sudo pacman -S --needed radare2 rizin cutter gdb
yay -S --needed ghidra checksec pwndbg gef binwalk apktool jadx \
        r2ghidra-dec detach-snowman 2>/dev/null || true

# Configuration de GDB avec pwndbg (ou GEF, jamais les deux en meme temps)
git clone https://github.com/pwndbg/pwndbg ~/tools/pwndbg
(cd ~/tools/pwndbg && ./setup.sh)
cat > ~/.gdbinit <<'EOF'
set history save on
set history size 10000
set print asm-demangle on
set disassembly-flavor intel
set pagination off
source /home/analyst/tools/pwndbg/gdbinit.py
EOF
```

Variables d'environnement utiles dans `~/.bashrc` ou `~/.zshrc` :

```bash
export RVS_TOOLS="$HOME/tools"
export PATH="$RVS_TOOLS:$PATH"
export PYTHONPATH="$HOME/rvs-venv/lib/python3.13/site-packages:$PYTHONPATH"
alias r2a='r2 -AA'
alias checksec='checksec --file'
alias stracef='strace -f -tt -s 256'
alias xx='xxd -g 1'
```

### 4.4 <span style="color:#FF5555">**VM de malware**</span> avec libvirt/QEMU (isolation)

```bash
sudo pacman -S --needed libvirt virt-manager qemu edk2-ovmf dnsmasq
sudo systemctl enable --now libvirtd
sudo usermod -aG libvirt "$USER"      # relogin necessaire

# Créer un reseau "isolated" (pas de pont vers l'hote, pas d'acces Internet)
cat > /tmp/rvs-isolated.xml <<'EOF'
<network>
  <name>rvs-isolated</name>
  <forward mode='none'/>
  <bridge name='virbr99' stp='on' delay='0'/>
  <ip address='192.168.99.1' netmask='255.255.255.0'>
    <dhcp>
      <range start='192.168.99.100' end='192.168.99.200'/>
    </dhcp>
  </ip>
</network>
EOF
virsh net-define /tmp/rvs-isolated.xml
virsh net-start rvs-isolated
virsh net-autostart rvs-isolated

# Snapshot propre AVANT toute execution suspecte
virsh snapshot-create-as malware_vm clean --description "Etat propre avant analyse"
# Apres chaque execution :
virsh snapshot-revert malware_vm clean
```

Pour capturer le trafic d'une VM sans le melanger avec celui de l'hote :

```bash
sudo tcpdump -i virbr99 -n -s 0 -w /tmp/malware_capture.pcap
# Puis analyse :
tshark -r /tmp/malware_capture.pcap -Y 'dns || http' -T fields -e frame.time -e ip.src -e dns.qry.name
```

> [LEGAL] N'analysez que des echantillons que vous avez le droit d'etudier (labs, CTF, echantillons de recherche, contrats d'audit). Une VM isolee protege votre hote, pas votre responsabilite juridique.

---

## 5. <span style="color:#8BE9FD">**Noyau Linux**</span> et paramètres utiles pour le laboratoire

```bash
uname -r                                  # Version du noyau
cat /etc/os-release                       # Distribution
zcat /proc/config.gz | grep -E 'CONFIG_.*(SECCOMP|PTRACE|YAMA|ASLR|MODULE)' 2>/dev/null
# Sur Arch, le fichier de config est aussi : /usr/lib/modules/$(uname -r)/build/.config
grep -E 'CONFIG_STRICT_DEVMEM|CONFIG_SECURITY_LOCKDOWN|CONFIG_BPF' /usr/lib/modules/$(uname -r)/build/.config
```

Paramêtres de securite (a connaitre par coeur, a ne modifier qu'en lab) :

| Paramêtre | Chemin | Effet | Valeur typique |
|---|---|---|---|
| ASLR | `/proc/sys/kernel/randomize_va_space` | 0=off, 1=mmap/PIE, 2=+pile | `2` |
| Yama ptrace_scope | `/proc/sys/kernel/yama/ptrace_scope` | 0=tout parent autorise, 1=parent seul, 2=root, 3=interdit | `1` |
| Core dumps | `ulimit -c` / `/proc/sys/kernel/core_pattern` | Autorise la sauvegarde de la memoire sur crash | `unlimited` en lab |
| perf_event_paranoid | `/proc/sys/kernel/perf_event_paranoid` | Acces aux compteurs materiels | `2` (ou `-1` en lab) |
| unprivileged_userns_clone | `/proc/sys/kernel/unprivileged_userns_clone` | Espaces de noms utilisateur | `1` |
| kmem | `/proc/sys/kernel/randomize_va_space` + config | Protection ring 0 | selons noyau |

Commandes de diagnostic noyau / processus :

```bash
cat /proc/sys/kernel/randomize_va_space
cat /proc/sys/kernel/yama/ptrace_scope
ulimit -c unlimited                       # autoriser les core dumps dans le shell courant
coredumpctl list                          # liste des crashes enregistres par systemd-coredump
coredumpctl debug <PID>                   # ouvrir directement le crash dans GDB
dmesg -T | tail -40                       # messages noyau horodates
journalctl -k -f                          # suivre les messages noyau en temps reel
```

> [IMPORTANT] Desactiver ASLR (`echo 0 | sudo tee /proc/sys/kernel/randomize_va_space`) facilite l'apprentissage des exploits mais ne doit jamais être fait sur une machine de production. Pour les CTF modernes, apprenez plutot a obtenir une fuite d'adresse (info leak).

---

## 6. <span style="color:#50FA7B">**Compiler des binaires de test**</span> (apprendre en experimentant)

Le meilleur moyen de comprendre ce que produit un compilateur est de compiler le meme petit programme avec differentes options et de comparer le desassemblage.

### 6.1 Programme de laboratoire minimal

```c
// lab.c
#include <stdio.h>
#include <string.h>

int check(const char *user, const char *serial) {
    char buf[32];
    if (strlen(user) > 31) return 0;
    strcpy(buf, user);          // volontairement vulnerable en -O0 pour le lab
    return strcmp(buf, serial) == 0;
}

int main(int argc, char **argv) {
    if (argc != 3) { puts("usage: lab <user> <serial>"); return 1; }
    if (check(argv[1], argv[2])) puts("OK");
    else puts("Invalid serial");
    return 0;
}
```

### 6.2 Matrice de compilation a comparer

```bash
# 1) Pedagogique : -O0, symboles, PIE desactive, protections minimales
gcc -O0 -g -no-pie -fno-stack-protector -z norelro -o lab_easy lab.c
checksec --file=lab_easy

# 2) Standard Arch : PIE + canary + RELRO + NX
gcc -O2 -g -o lab_default lab.c
checksec --file=lab_default

# 3) Fortement optimise + CET (comme les binaires modernes)
gcc -O3 -flto -fcf-protection=full -D_FORTIFY_SOURCE=3 -o lab_hard lab.c
checksec --file=lab_hard

# 4) Statique (beaucoup de gadgets, pas de PLT)
gcc -O2 -static -no-pie -o lab_static lab.c
file lab_static

# 5) Desassemblage compare (syntaxe Intel)
objdump -d -M intel --disassemble=check lab_easy
objdump -d -M intel --disassemble=check lab_default
objdump -d -M intel --disassemble=check lab_hard
```

Observations attendues :
- `-O0` : prologue `push rbp ; mov rbp, rsp ; sub rsp, N`, variables sur la pile, `call strlen@plt`, `call strcpy@plt`, `call strcmp@plt` lisibles.
- `-O2/-O3` : `strlen` et `strcpy` often inlines ou remplaces par des operations SIMD ; variables promues en registres ; `strcmp` parfois remplace par un `memcmp` ou une comparaison de mots 64 bits.
- `-fstack-protector` : insertion de `mov rax, fs:0x28` puis `xor rax, [rbp-...]` et `jne __stack_chk_fail@plt` avant `ret`.
- `-no-pie` : adresses absolues (`mov edi, 0x40200a`) au lieu de `lea rdi, [rip+...]`.

### 6.3 Ecrire un premier programme en assembleur (NASM, ELF64 minimal)

```nasm
; hello.asm — Linux x86-64, syscall write(1, msg, len) puis exit(0)
section .data
    msg db "Hello depuis NASM", 10
    len equ $ - msg

section .text
    global _start
_start:
    mov rax, 1              ; __NR_write
    mov rdi, 1              ; fd = stdout
    mov rsi, msg            ; buffer (adresse absolue, binaire non-PIE)
    mov rdx, len            ; taille
    syscall

    mov rax, 60             ; __NR_exit
    xor rdi, rdi            ; code 0
    syscall
```

```bash
nasm -f elf64 hello.asm -o hello.o
ld hello.o -o hello
./hello
readelf -hW hello | grep -E 'Type|Entry'
objdump -d -M intel hello
strace ./hello
```

### 6.4 Version PIE position-independent (avec `default rel`)

```nasm
default rel
section .data
    msg db "Hello PIE", 10
    len equ $ - msg
section .text
    global _start
_start:
    mov eax, 1
    mov edi, 1
    lea rsi, [rel msg]      ; RIP-relative : independant de la base de chargement
    mov edx, len
    syscall
    mov eax, 60
    xor edi, edi
    syscall
```

```bash
nasm -f elf64 pie.asm -o pie.o
ld -pie pie.o -o pie       # ou gcc -pie -nostdlib pie.o -o pie
file pie                   # ELF 64-bit LSB pie executable
```

---

## 7. <span style="color:#BD93F9">**Systemd**</span> pour orchestrer le laboratoire

Creer un service isole pour faire tourner un binaire de test ou un serveur vulnerable :

```ini
# /etc/systemd/system/rvs-target.service
[Unit]
Description=Service de test isole pour analyse
After=network.target

[Service]
Type=simple
User=analyst
WorkingDirectory=/home/analyst/labs
ExecStart=/home/analyst/labs/vuln_server
Restart=no
# Isolation (lab)
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
NoNewPrivileges=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=256M
CPUQuota=50%

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl start rvs-target.service
systemctl status rvs-target.service
journalctl -f -u rvs-target.service
sudo systemctl stop rvs-target.service
```

Commandes systemd utiles :

```bash
systemctl list-units --type=service --state=running
systemctl enable --now sshd.service
systemctl disable --now bluetooth.service
systemd-analyze security rvs-target.service   # note d'exposition du service
systemd-cgtop                                 # ressources par cgroup
```

---

## 8. <span style="color:#8BE9FD">**Verification finale de l'environnement**</span>

Un script de sante pour verifier que tout est pret avant de commencer les exercices :

```bash
cat > ~/rvs-check.sh <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "[*] Systeme : $(cat /etc/os-release | grep PRETTY_NAME)"
echo "[*] Noyau   : $(uname -r) ($(uname -m))"
echo "[*] ASLR    : $(cat /proc/sys/kernel/randomize_va_space)"
echo "[*] ptrace  : $(cat /proc/sys/kernel/yama/ptrace_scope)"
for tool in gcc clang nasm gdb objdump readelf strings file \
            r2 rizin ghidraRun strace ltrace valgrind \
            qemu-x86_64 binwalk yara checksec python3; do
    if command -v "$tool" >/dev/null 2>&1; then
        printf "  [OK]   %s -> %s\n" "$tool" "$(command -v "$tool")"
    else
        printf "  [MISS] %s\n" "$tool"
    fi
done
source ~/rvs-venv/bin/activate 2>/dev/null || true
python3 - <<'PY'
mods = ["pwn", "capstone", "keystone", "unicorn", "angr", "z3", "lief", "pefile", "frida"]
for m in mods:
    try:
        __import__(m)
        print(f"  [OK]   python:{m}")
    except Exception as e:
        print(f"  [MISS] python:{m} ({e})")
PY
EOF
chmod +x ~/rvs-check.sh
~/rvs-check.sh
```

### Checklist de securite du laboratoire

- [ ] VM malware dediee, sans dossiers partages avec l'hote, snapshot propre cree.
- [ ] Reseau de la VM en mode `isolated` ou NAT strictement filtre, capture pcap activee.
- [ ] Aucune analyse d'echantillon inconnu sur la machine principale ni avec un compte root/administrateur.
- [ ] Outils a jour (`pacman -Syu`, `pip list --outdated` dans le venv).
- [ ] Liste des paquets sauvegardee (`pacman -Qqe > pkglist.txt`, `pip freeze > requirements.txt`).
- [ ] Copies originales des binaires conservees avec leur empreinte `sha256sum` avant tout patch.
- [ ] Journal de bord (notes horodatees, hypotheses, commandes, resultats) pour chaque analyse.
"""
