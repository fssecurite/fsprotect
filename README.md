# fsprotect: password-protect folders and files on Linux, even against root

**fsprotect is a free command-line tool that locks folders and files on Linux
with a password.** While it runs, the Linux kernel refuses every program that
hasn't logged in, including programs running as **root**: no opening,
reading, changing, deleting, renaming or copying out. You unlock with your own
fsprotect password, for one shell, one command, or all your apps for a set
time.

```console
$ sudo cat ~/vault/notes.txt
cat: /home/alice/vault/notes.txt: Operation not permitted
$ sudo kill -9 $(pidof fsprotect)
kill: (2210): Operation not permitted

$ fsprotect -login
Password for alice:
Authenticated as alice (uid 1000, pid 61144). Your protected folders and files are unlocked in this shell; 'exit' locks them again.
$ cat ~/vault/notes.txt
my notes
$ exit
```

| Quick facts | |
|---|---|
| **What it does** | Locks folders and single files behind a password, enforced by the kernel |
| **Protects against** | Other users, malware and ransomware under your account, and root, on a running system |
| **Doesn't protect against** | Reading the disk while Linux isn't running fsprotect (use encryption for that) |
| **Runs on** | Linux 5.17 or newer, x86_64 or arm64; tested on 7.0 |
| **Interface** | Command line, plus a background service (systemd) |
| **Install** | `.deb` or `.rpm` package, or one static binary |
| **Written in** | Go and C |
| **License** | GPL-2.0-only |

**Documentation:** [User manual](USER_MANUAL.md) (every command) ·
[FAQ](FAQ.md) · [Security model](SECURITY.md) (what it can and can't stop) ·
[Architecture](docs/ARCHITECTURE.md) · [Changelog](CHANGELOG.md)

## Contents

- [What fsprotect is (and is not)](#what-fsprotect-is-and-is-not)
- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Install](#install)
- [Quick start](#quick-start)
- [Commands](#commands)
- [Security model in short](#security-model-in-short)
- [Troubleshooting](#troubleshooting)
- [Project layout](#project-layout)
- [License](#license)

## What fsprotect is (and is not)

fsprotect is **access control**, not encryption. Files stay on disk as they
are; the kernel refuses to hand them out. That has two consequences:

- **While the machine runs**, a protected folder is closed to other users,
  to malware running under your own account, and to root, until you unlock
  it with your fsprotect password (separate from your Linux password).
- **When the machine is off**, anyone with the disk can read it on another
  computer. For data at rest, combine fsprotect with full-disk encryption
  (LUKS) or folder encryption (fscrypt, gocryptfs).

| You want to... | Use |
|---|---|
| Keep root, other users and same-user malware out of a folder on a running machine | **fsprotect** |
| Stop ransomware under your account from changing or deleting a folder | **fsprotect**, while the folder is locked (and keep backups) |
| Let only one program, such as a web server, read a config folder | **fsprotect** with `-allow read -allow-apps` |
| Keep a stolen or powered-off disk unreadable | LUKS, fscrypt, gocryptfs (with fsprotect on top, if you like) |
| Keep other non-root users out | `chmod 700` is enough |
| Confine one program to some files | AppArmor, SELinux, Landlock |

## Features

- **Kernel-enforced locking of folders and single files.** Everything inside
  a protected folder is covered, including new files, hard links made before
  or after protection started, files moved in, and mounts inside it.
- **Root can't get in, or turn it off.** Outside a session, root gets
  `Operation not permitted` too. It can't kill, trace or inspect the daemon,
  detach its kernel hooks, rewrite its maps, unmount the filesystem that holds
  them, read the disk underneath a protected folder, or edit the user database.
  Stopping protection takes **every** vault user's password.
- **Separate vault passwords.** Passwords and recovery keys are stored only as
  salted Argon2id hashes (64 MiB of memory per guess, which makes guessing
  with graphics cards expensive). Passwords are wiped from the daemon's
  memory after each request. Resetting your Linux password (`sudo passwd`)
  does not open the vault.
- **One-time recovery key** (160 bits) for a forgotten password. Each key works
  once.
- **Two ways to unlock:**
  - **A session** (default): `fsprotect -login` unlocks only that shell or
    command and what it starts. Other terminals and apps stay locked. Exiting
    locks again.
  - **All apps of your Linux user** (opt-in): `fsprotect -login -all-apps -for 1h`
    unlocks for desktop apps too (file managers, editors, IDEs), and locks
    again by itself when the time is up.
- **Linux user binding.** A vault user can be tied to a Linux UID, so no other
  UID, root included, can log in as that vault user.
- **Fine-grained sharing with `-allow`, `-allow-apps` and `-allow-users`.**
  Let everyone outside the session `read`, `write`, `create` or `delete` on a
  path (normal Linux permissions still apply), and optionally restrict that
  access to specific executable binaries (`-allow-apps nginx,nano`, checked by
  real binary inode) and/or specific Linux users (`-allow-users www-data`).
  `chmod` and `chown` always stay with the owner's session.
- **Hardened sessions.** Session processes can't be traced, inspected,
  signalled to dump core, or have their limits changed from outside the
  session. Sessions start with core dumps off and without `LD_PRELOAD`.
- **Can't be disabled without the password.** While it runs, root can't
  disable, mask, edit or delete the boot service (`systemctl disable` is
  refused) until `fsprotect stop` gets every vault user's password.
- **Survives reboots.** A systemd unit (`Type=notify`) starts protection
  before user logins. Killing the daemon does not unlock anything: the hooks
  stay pinned in the kernel.
- **Audit log** of every refused access (`[BLOCKED]`), allowed access
  (`[ALLOWED]`), tampering attempt (`[TAMPER]`), login (`[AUTH]`) and change
  (`[ADMIN]`) under `/var/log/fsprotect/` (`fsprotect.log` combined, plus
  `allowed.log`, `blocked.log`, `tamper.log`, and `actions.log`), all mode
  `0600` and rotated weekly, with repeats folded.
- **One binary for many kernels.** It adapts to the running kernel when it
  starts, with no rebuild per kernel.
- **Packages:** `.deb` and `.rpm` (installed to `/usr/bin`, with a systemd
  unit and log rotation).

## How it works

```
 sudo fsprotect useradd ...          sudo fsprotect run (daemon, root)
 ┌────────────────────────┐          ┌──────────────────────────────────────┐
 │ /etc/fsprotect/        │ ───────► │ 1. check the kernel, locate hook args│
 │   fsprotect.db (JSON,  │          │ 2. load the kernel guard             │
 │   Argon2id hashes)     │          │ 3. resolve every protected path to   │
 └────────────────────────┘          │    inodes; fill the kernel maps      │
                                     │ 4. attach + pin 23 kernel hooks      │
 fsprotect -login                    │ 5. serve logins on /run/fsprotect.sock│
 ┌────────────────────────┐ password └──────────────────────────────────────┘
 │ client ────────────────┼────────►  checks the hash, then marks the
 │ (then execs your shell)│           caller's PID as a session in the kernel
 └────────────────────────┘

 Kernel, on every open/unlink/rename/link/setattr/mount/... :
   walk from the file up through its parent folders; if any of them is a
   protected inode, allow only the owner's session (or what -allow permits).
```

The kernel guard is written in C and the daemon and CLI in Go. A session is a
process ID in a kernel table; children inherit it at `fork`, and it
disappears when the process exits. Details are in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Requirements

| Requirement | How to check |
|---|---|
| Linux **5.17 or newer**, x86_64 or arm64 (5.8–5.16 is experimental and currently not expected to work) | `uname -r` |
| Kernel type information | `fsprotect check` |
| Kernel hook support built in and **active** | `fsprotect check` |
| Kernel lockdown not in `confidentiality` mode | `cat /sys/kernel/security/lockdown` |
| systemd (for auto-start; optional) | `systemctl --version` |
| Go 1.27+ (only to build from source) | `go version` |

`fsprotect check` tests all kernel requirements at once and needs no root:

```console
$ fsprotect check
Kernel 7.0.0-48-generic (x86_64)
  ok    kernel type information: available
  ok    kernel hook support built in: yes
  ok    kernel hook support active: yes
  ok    kernel event ring buffer: Linux 5.8 or newer
  ok    folder walk: full-depth loop (Linux 5.17+, 256 levels)
  ok    kernel lockdown: none
  ok    hooks: all 23 found, arguments located
fsprotect can run on this kernel.
```

If kernel hook support isn't active, `fsprotect check` prints the exact
kernel command-line setting to add. Put it in `GRUB_CMDLINE_LINUX` in
`/etc/default/grub`, run `sudo update-grub` (or `grub2-mkconfig`), and
reboot.

## Install

**From a package** (`.deb` for Debian and Ubuntu; `.rpm` for Fedora, RHEL and
openSUSE):

```bash
packaging/build-packages.sh                        # builds dist/*.deb and dist/*.rpm
sudo apt install ./dist/fsprotect_1.0.1-1_amd64.deb
# or: sudo dnf install ./dist/fsprotect-1.0.1-1.x86_64.rpm
```

The package installs `/usr/bin/fsprotect`,
`/usr/lib/systemd/system/fsprotect.service` and
`/etc/logrotate.d/fsprotect`, then enables and starts the service. To update
or remove it later, run `sudo fsprotect stop` first.

**From source:**

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o fsprotect .   # static, stripped
sudo install fsprotect /usr/local/bin/
sudo fsprotect service install                # optional: start at every boot
```

For arm64: `CGO_ENABLED=0 GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o fsprotect-arm64 .`

Install the binary **outside** every folder you will protect, or nobody can run
`fsprotect -login` while protection is on.

## Quick start

```bash
fsprotect check                                    # 1. can this kernel run it?
mkdir -p ~/vault                                   # 2. the folder to protect
sudo fsprotect useradd -path ~/vault               # 3. choose a vault password;
                                                   #    save the recovery key it prints
sudo fsprotect run                                 # 4. start protection (or: sudo fsprotect service install)

sudo ls ~/vault                                    # 5. refused, even for root
fsprotect -login                                   # 6. unlocked shell (no sudo); 'exit' locks
fsprotect -login -all-apps -for 1h                 #    or: all your apps, for one hour
fsprotect logout                                   #    lock all-apps early
sudo fsprotect stop                                # 7. end protection (every user's password)
```

`useradd` without `-user` names the vault user after your Linux login user
(the one behind `sudo`) and binds it to that UID.

## Commands

| Command | Who runs it | What it does |
|---|---|---|
| [`check`](USER_MANUAL.md#1-check-your-system) | anyone | Check that this kernel can run fsprotect (`-v`: hook details) |
| [`useradd`](USER_MANUAL.md#2-create-a-vault-user-useradd) | root | Create a vault user with password, recovery key and paths (or add paths to an existing one) |
| [`run`](USER_MANUAL.md#run-in-a-terminal-run) | root | Start the protection daemon |
| [`service install`/`status`/`uninstall`](USER_MANUAL.md#start-at-every-boot-service-install) | root / anyone | Manage the systemd unit |
| [`login`](USER_MANUAL.md#4-unlock-login-and-lock-logout) (`-login`) | the user | Unlock: a shell, one command, or all apps (`-all-apps [-for 1h]`) |
| [`logout`](USER_MANUAL.md#lock-all-apps-unlocks-logout) (`-logout`) | the user | Lock all-apps unlocks of your Linux user |
| [`addpath`, `addfile`](USER_MANUAL.md#add-folders-or-files-addpath-addfile) | root + user's password | Add paths, or change their `-allow` / `-allow-apps` / `-allow-users` |
| [`rmpath`](USER_MANUAL.md#remove-paths-rmpath) | root + user's password | Remove paths (even ones already deleted) |
| [`updatepath`](USER_MANUAL.md#replace-paths-updatepath) | root + user's password | Replace one path, or the whole list |
| [`users`](USER_MANUAL.md#list-users-users) | root | List vault users, UIDs and paths |
| [`passwd`](USER_MANUAL.md#change-a-password-passwd) | the user | Change the vault password (`-rotate-key`: new recovery key) |
| [`recover`](USER_MANUAL.md#reset-a-forgotten-password-recover) | the user | Reset a forgotten password with the recovery key |
| [`userdel`](USER_MANUAL.md#delete-a-user-userdel) | root + user's password | Delete a vault user and unprotect its paths |
| [`reload`](USER_MANUAL.md#rescan-reload) | root | Rescan protected paths for new hard links and mounts |
| [`stop`](USER_MANUAL.md#stop-protection-stop) | root + every user's password | Remove all protection and stop the daemon |

Run `fsprotect <command> -h` for a command's flags. The
[full flag reference](USER_MANUAL.md#10-flag-reference) is in the manual.

## Security model in short

fsprotect stops, for every process without a session for the path (other
users, your own account's malware, **root**):

- reading, writing, creating, deleting, renaming, linking, `chmod`/`chown`,
  mounting on, or connecting to unix sockets in protected paths;
- getting at them through hard links, file handles (`open_by_handle_at`),
  overlayfs, or the raw disk device;
- stopping, tracing or reconfiguring the daemon, its hooks, maps and pins;
- reading a session's memory (ptrace, `/proc`, core dumps).

It can **not** stop a root user who loads a kernel module (enable Secure Boot
and `lockdown=integrity`), starts the computer without fsprotect or reads the
disk elsewhere (use disk encryption), or captures your password as you type it. While an
`-all-apps` unlock is on, every process of your Linux user can read the vault,
and root can switch to that user. The full list is in
[SECURITY.md](SECURITY.md).

## Troubleshooting

| Symptom | Fix |
|---|---|
| Nothing is blocked | Run `fsprotect check`; every line must say `ok` (see [Requirements](#requirements)). |
| `login refused: user "..." belongs to linux uid 1000 (caller uid is 0)` | Don't use `sudo` with `login`. |
| A desktop app can't open files inside the vault (Dolphin → Kate, VS Code) | The app runs outside your shell's session. Use `fsprotect -login -- kate FILE`, or `fsprotect -login -all-apps -for 1h`. |
| `login refused: it is being traced ...` | Don't run `fsprotect login` under `strace`/`gdb` from outside a session. |
| `... is already protected for another vault ...` | One inode belongs to one vault user only. |
| `systemctl disable fsprotect` says `Access denied` | By design. Run `sudo fsprotect stop` first. |
| `systemctl stop fsprotect` is refused | By design. Use `sudo fsprotect stop`. |
| `cannot reach the fsprotect daemon` | Start it: `sudo fsprotect run` or `sudo systemctl start fsprotect`. |

More in the [manual](USER_MANUAL.md#11-errors-and-fixes) and the [FAQ](FAQ.md).

## Project layout

| Path | Contents |
|---|---|
| `protector.*.c` | Kernel guard: 23 hooks, its tables, the path walk |
| `daemon.go` | `run`: loading, attaching and pinning, socket server, sessions, logging |
| `rules.go` | Turning protected paths into kernel map entries, safely and in order |
| `kernel.go` | `check`: kernel requirements, adapting to the running kernel |
| `guard.go` | Mounts, inode keys, raw block devices, hard-link scan |
| `db.go` | User database, password and recovery-key hashing, path rules |
| `client.go`, `main.go` | `login`/`logout` client and every other command |
| `protector_*.go`/`.o`, `protectorlegacy_*` | Generated kernel guard objects (full and bounded-loop builds); don't edit |
| `fsprotect.service` | systemd unit |
| `packaging/` | deb and rpm builder, rpm spec, logrotate rule |
| `*_test.go` | Unit, protocol and security regression tests (`go test -race ./...`) |
| `docs/`, `*.md`, `llms.txt` | Documentation |

Rebuild the kernel guard objects after editing its C source (needs clang):
`GOFLAGS=-mod=mod go generate`.

## License

GPL-2.0-only.
