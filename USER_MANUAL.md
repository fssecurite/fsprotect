# fsprotect user manual

[← README](README.md) · [FAQ](FAQ.md) · [Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md)

How to lock folders and files on Linux with a password using **fsprotect**:
installation, unlocking, sharing, passwords, logs, and fixes for common errors.
Examples use a Linux user `alice` and a folder `~/vault`; replace them with
your own.

## Contents

1. [Check your system](#1-check-your-system)
2. [Create a vault user (`useradd`)](#2-create-a-vault-user-useradd)
3. [Start protection](#3-start-protection)
4. [Unlock (`login`) and lock (`logout`)](#4-unlock-login-and-lock-logout)
5. [Manage protected folders and files](#5-manage-protected-folders-and-files)
6. [Passwords and recovery keys](#6-passwords-and-recovery-keys)
7. [Manage vault users](#7-manage-vault-users)
8. [Rescan, logs and stopping](#8-rescan-logs-and-stopping)
9. [Scripting with `-password-stdin`](#9-scripting-with--password-stdin)
10. [Flag reference](#10-flag-reference)
11. [Errors and fixes](#11-errors-and-fixes)

---

## 1. Check your system

```bash
fsprotect check        # no root needed
fsprotect check -v     # also lists each kernel hook's arguments
```

Every line must say `ok`. fsprotect needs Linux 5.17 or newer with kernel type
information and kernel hook support switched on. If `kernel hook support
active` fails, the message shows the exact setting to add to
`GRUB_CMDLINE_LINUX` in `/etc/default/grub`. Then run
`sudo update-grub` (Debian/Ubuntu) or
`sudo grub2-mkconfig -o /boot/grub2/grub.cfg` (Fedora/RHEL), and reboot.

Paths can be up to 256 folders deep. A deeper path on a filesystem that holds a
protected folder is refused, rather than left unchecked. (A separate build for
Linux 5.8–5.16 exists, but is experimental and currently not expected to work.)

Install the `fsprotect` binary **outside** any folder you will protect
(`/usr/bin` from a package, or `/usr/local/bin`). Otherwise `fsprotect -login`
itself is locked away.

---

## 2. Create a vault user (`useradd`)

A **vault user** has a password, a recovery key and a list of protected
folders and files. Create the folders first: protection is tied to the
folder itself (its inode), not to its name.

```bash
mkdir -p ~/vault
sudo fsprotect useradd -path ~/vault
```

What happens:

- Without `-user`, the vault user is named after your Linux login user (the
  user behind `sudo`) and **bound to its UID**. Only processes of that UID can
  then log in as this vault user; root can't.
- You choose a **vault password** (at least 8 characters, asked twice). Make
  it different from your Linux password, so `sudo passwd alice` doesn't open
  the vault.
- A **recovery key** is printed **once**, like
  `ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567`. Store it outside the vault.
- If the daemon runs, protection starts at once. Otherwise it starts with
  `fsprotect run`.

More forms:

```bash
# folders and single files together
sudo fsprotect useradd -path ~/vault -path ~/projects/secret -file ~/notes/keys.txt

# a vault user with another name, not bound to a UID
sudo fsprotect useradd -user team-docs -path /srv/team-docs

# let everyone else read (Linux permissions still decide who exactly)
sudo fsprotect useradd -path ~/public-but-fixed -allow read
```

Running `useradd` again for an existing vault user asks for that user's
password and adds the new paths (it never creates a duplicate).

Paths are refused when they are system folders (`/`, `/etc`, `/usr`, ...),
belong to fsprotect itself, or overlap a path another vault user protects.
That includes another vault's file reached through a hard link.

Up to 60 vault users are supported.

---

## 3. Start protection

### Start at every boot (`service install`)

If you installed a **package**, the service is already installed and running:

```bash
systemctl status fsprotect
```

For a binary you built yourself:

```bash
sudo fsprotect service install          # installs /usr/local/bin/fsprotect and the unit, enables, starts
fsprotect service status
sudo fsprotect service uninstall        # after 'sudo fsprotect stop'
```

| Flag | Default | Meaning |
|---|---|---|
| `-bin PATH` | `/usr/local/bin/fsprotect` | Where to install the binary |
| `-unit PATH` | `/etc/systemd/system/fsprotect.service` | Where to write the unit |
| `-socket PATH` | `/run/fsprotect.sock` | Daemon socket |
| `-no-start` | off | Enable for boot without starting now |

`service install` first runs the same checks as `fsprotect check`, and
installs nothing on a kernel that can't run fsprotect. On a system with the
package installed it refuses: update through the package manager instead.

The unit starts before user logins (`Before=systemd-user-sessions.service
display-manager.service getty.target`), so protection is on before anyone can
log in. `systemctl stop` and `restart` are refused by design. Use
`sudo fsprotect stop`.

**The service can't be switched off without the password.** While the daemon
runs and the service is enabled, `systemctl disable`, `mask` and `edit`, and
deleting or replacing the unit or the program, are refused for everyone, root
included. To disable it:

```bash
sudo fsprotect stop                 # every vault user's password
sudo systemctl disable fsprotect
```

After a plain `systemctl enable fsprotect`, run `sudo fsprotect reload` so the
running daemon starts guarding the service. The daemon's log warns at start if
the service isn't enabled, because then nothing is protected after a reboot.

**Packages and upgrades:**
- The `.deb` and `.rpm` install `/usr/bin/fsprotect`,
  `/usr/lib/systemd/system/fsprotect.service` and `/etc/logrotate.d/fsprotect`
  (weekly, 8 weeks kept).
- Upgrading or removing the package is refused while protection is active.
  Run `sudo fsprotect stop` first; an upgrade starts the service again.

### Run in a terminal (`run`)

```bash
sudo fsprotect run
sudo fsprotect run -log /var/log/fsprotect/fsprotect.log -log-repeats 1m
```

| Flag | Default | Meaning |
|---|---|---|
| `-db FILE` | `/etc/fsprotect/fsprotect.db` | User database. Its whole folder is locked while the daemon runs, so give it a folder of its own. |
| `-socket PATH` | `/run/fsprotect.sock` | Socket for logins and commands |
| `-log FILE` | `/var/log/fsprotect/fsprotect.log` | Combined audit log (mode 0600); category logs are written beside it |
| `-log-all` | `true` | Also log allowed attempts on protected paths to `allowed.log` and `fsprotect.log` |
| `-log-repeats D` | `1m` | Fold identical log lines within this window; `0` logs every event |
| `-allow-raw-disk` | off | Let root read the disks under protected folders. This weakens protection. |

Signals don't stop the daemon. `kill`, `pkill` and `systemctl stop` are
refused, Ctrl-C is ignored, and `SIGHUP` triggers a rescan.

Test it:

```console
$ sudo cat ~/vault/notes.txt
cat: /home/alice/vault/notes.txt: Operation not permitted
```

---

## 4. Unlock (`login`) and lock (`logout`)

`login`, `-login` and `--login` are the same command. Run it as yourself,
**not** with `sudo`.

### A shell (default)

```bash
fsprotect -login
```

Starts your `$SHELL` with your protected paths unlocked. Only that shell and
what it starts get access; other terminals and running apps stay locked.
`exit` locks again. To turn the current terminal into the session instead of
opening a nested shell, run `exec fsprotect -login`.

### One command

```bash
fsprotect -login -- ls -la ~/vault
fsprotect -login -- cp report.pdf ~/vault/
fsprotect -login -- kate ~/vault/notes.txt
```

### All apps of your Linux user (`-all-apps`), for a set time (`-for`)

Desktop apps often open files from processes outside your shell. For example,
Dolphin starts Kate through D-Bus, and VS Code may already be running. For
those, unlock for every process of your Linux UID:

```bash
fsprotect -login -all-apps -for 1h     # locks again by itself after one hour
fsprotect -login -all-apps             # until you run: fsprotect logout
```

- **`-for`:** takes durations like `30m`, `1h` or `8h`, up to `744h` (31 days).
  At the deadline the kernel itself stops honouring the unlock, even if the
  daemon were gone. The clock keeps running during suspend.
- **Mixed unlocks:** if you also have an unlock without `-for` on the same
  Linux UID, the daemon still ends the timed one on time, within about a second.
- **Logging in again** with `-all-apps` sets a new limit (or none) for that vault
  user.
- **`-for` needs `-all-apps`.** A shell session already ends when you exit it.
- **Under `sudo`, `-all-apps` is refused,** because it would unlock for every
  root process.

> **Trade-off:** while an all-apps unlock is active, every process running as
> your Linux UID can use your protected paths, including malware under your
> account, and root after switching to your user (`sudo -u alice`). Prefer a
> short `-for`.

### Lock all-apps unlocks (`logout`)

```bash
fsprotect logout               # all all-apps unlocks of your Linux UID
fsprotect logout -user alice   # only this vault user's
```

`logout` (also `-logout`) needs no password. Shell sessions lock when you
exit them.

### Session hardening

A session started with `login` begins with core dumps off (hard limit 0) and
without `LD_PRELOAD`/`LD_AUDIT`, and gets `FSPROTECT_USER` set in its
environment. Processes outside the session can't trace or inspect it, send it
core-dumping signals, or change its resource limits. The login is refused if
the `fsprotect` process is being traced from outside a session, or if it
exited before the session started.

---

## 5. Manage protected folders and files

While the daemon runs, these commands need `sudo` **and** the vault user's
password, and take effect at once. `-user` defaults to `$FSPROTECT_USER`
(inside a session) or your Linux login user.

### Add folders or files (`addpath`, `addfile`)

```bash
sudo fsprotect addpath -path ~/vault2
sudo fsprotect addpath -path ~/dir1,~/dir2 -file ~/secret.txt
sudo fsprotect addfile -file ~/keys/id.pem -file ~/keys/ca.pem
```

`addfile` accepts regular files only. Paths may be repeated or comma-separated.

### Let others in (`-allow`)

By default (`none`) only the owner's session can touch a protected path. With
`-allow`, everyone outside the session may do the listed things. Ordinary
Linux permissions still decide which users that is.

| Value | Short | Allows outside the session |
|---|---|---|
| `none` (default) | | nothing |
| `read` | `r` | open for reading, list folders, run programs |
| `write` | `w` | open for writing, truncate, change times; connect to unix sockets |
| `create` | `c` | create files, folders, symlinks, device nodes; be a hard-link or rename target |
| `delete` | `d` | delete files and folders |
| `rw`, `read-write` | | `read,write` |
| `all` | | `read,write,create,delete` |

Combine with commas, like `-allow read,create`.
- **Renames** need `delete` on the source and `create` on the target (plus
  `delete` there when it replaces a file).
- **Moving something out of the vault**, or between vaults, needs the
  owner's session.
- **Always owner-only:** `chmod`, `chown`, hard-linking a protected file out,
  and mounts.

Change the access of paths you already protect by adding them again with the
new value. That replaces the old setting:

```bash
sudo fsprotect addpath -path ~/vault -allow read
sudo fsprotect addpath -path ~/vault -allow none
```

Restrict `-allow` to **specific applications and/or Linux users** (no time
limit; distinct from `login -all-apps -for`):

```bash
# All users may run nginx or nano to read /etc/nginx; cat, vim, etc. are blocked
sudo fsprotect addpath -path /etc/nginx -allow read -allow-apps nginx,nano

# Only Linux user www-data (or numeric UID 33) may read /etc/nginx, any app
sudo fsprotect addpath -path /etc/nginx -allow read -allow-users www-data

# Combine both: ONLY www-data running the real nginx binary may read /etc/nginx
sudo fsprotect addpath -path /etc/nginx -allow read -allow-users www-data -allow-apps nginx

# Clear restrictions (allow any process / any user again for -allow)
sudo fsprotect addpath -path /etc/nginx -allow-apps none -allow-users none
```

After upgrading a listed service binary (e.g. `apt upgrade nginx`), run
`sudo fsprotect reload` so the kernel picks up the new executable inode.

Nested restrictions are ANDed: if an outer folder and an inner path both set
`-allow-apps` or `-allow-users`, a caller must satisfy both. If a restricted
file is atomically replaced (e.g. `vim`, `sed -i`), the restriction marker
carries over to the new inode immediately (fail-closed) and fsprotect rescans
to sync the allowlists.

These options check which program file runs and under which UID. They keep
ordinary programs and users out, but not root, who can switch to an allowed
user or make an allowed program read the files.

### Replace paths (`updatepath`)

```bash
sudo fsprotect updatepath -old ~/old-vault -new ~/new-vault             # keeps its -allow
sudo fsprotect updatepath -old ~/old-vault -new ~/new-vault -allow read
sudo fsprotect updatepath -path ~/vault -file ~/secret.txt              # replace the whole list
```

New paths are protected before old ones are released, so nothing is briefly
open.

### Remove paths (`rmpath`)

```bash
sudo fsprotect rmpath -path ~/old-vault
sudo fsprotect rmpath -file ~/secret.txt
```

Nothing is deleted from disk. `rmpath` also works for a path that no longer
exists.

### Things to know

- **Recreated folders:** protection follows the folder, not its name.
  Deleting and recreating a protected folder needs `sudo fsprotect reload`
  (or `updatepath`).
- **Moving a folder** above a protected path, or mounting something over it,
  doesn't lift protection. The old folder stays protected.
- **Hard links:** files with other hard links (made before or after) stay
  protected under every name.

---

## 6. Passwords and recovery keys

`passwd` and `recover` don't need `sudo`.

### Change a password (`passwd`)

```bash
fsprotect passwd                 # current password, then the new one twice
fsprotect passwd -rotate-key     # also print a new recovery key; the old one stops working
```

If someone else (an administrator) created your vault user, they saw your
first password and recovery key. Run `fsprotect passwd -rotate-key` right
away.

### Reset a forgotten password (`recover`)

```bash
fsprotect recover
```

Enter the recovery key (hyphens and letter case don't matter), then a new
password. A recovery key works **once**: the reset prints a new key.

If both the password and the recovery key are lost:
1. Boot into recovery mode.
2. Run `systemctl disable fsprotect`, then reboot.
3. Edit or remove the user in `/etc/fsprotect/fsprotect.db` (JSON).

That is also what anyone with physical access could do; see
[SECURITY.md](SECURITY.md).

---

## 7. Manage vault users

### List users (`users`)

```console
$ sudo fsprotect users
0   alice (uid 1000)
      /home/alice/vault
      /home/alice/notes/keys.txt   (others may read)
```

Password and recovery-key hashes are never shown.

### Delete a user (`userdel`)

```bash
sudo fsprotect userdel -user alice
```

- **Requirements:** `-user` is required, and so is that user's password, so
  root alone can't use `userdel` to unlock someone's folders.
- **What it does:** it lifts protection from all the user's paths and removes
  the user, its access settings and its hashes. It ends the user's sessions
  and clears its all-apps unlocks.
- **What it keeps:** files on disk are not touched. The user's number isn't
  reused until the daemon restarts.

---

## 8. Rescan, logs and stopping

### Rescan (`reload`)

```bash
sudo fsprotect reload
```

Rescans every protected path for new hard links and for filesystems mounted
inside it, and protects a recreated folder. It only adds protection, and uses
the users the daemon has in memory (it never re-reads the database file). A
folder moved into a vault is rescanned automatically, within about 10 seconds.

### Logs

- **Running in a terminal:** the log goes to the terminal, plus the `-log` file
  if you gave one.
- **As a service:** run `sudo journalctl -u fsprotect -f`, or read the files
  under `/var/log/fsprotect/` (all mode `0600`, rotated weekly):
  - `fsprotect.log` — combined log of all events and daemon messages
  - `allowed.log` — `[ALLOWED]` attempts (read, write, create, delete, etc.)
  - `blocked.log` — `[BLOCKED]` denied attempts
  - `tamper.log` — `[TAMPER]` attempts on fsprotect itself
  - `actions.log` — `[AUTH]` and `[ADMIN]` actions (logins, user/path/password/stop changes)

| Prefix | Meaning |
|---|---|
| `[BLOCKED]` | A protected file or folder operation was refused, e.g. `[BLOCKED] open name="notes.txt" ino=1234 pid=... uid=0 comm="cat" session=none` |
| `[TAMPER]` | An attempt on fsprotect itself was refused: a signal, ptrace or `/proc`, its kernel objects, an unmount, a raw disk read, a session's core dump or limits |
| `[ALLOWED]` | A permitted attempt (read, write, create, delete, etc.) on a protected path when `-log-all` is enabled (default) |
| `[AUTH]` | A login, refusal, logout or all-apps expiry |
| `[ADMIN]` | A user, path, password or stop change |

Identical lines within the `-log-repeats` window are folded into one summary
line.

### Stop protection (`stop`)

```bash
sudo fsprotect stop
```

Asks for every vault user's password, in the order `sudo fsprotect users`
lists them. Only when all are right are the hooks detached and protection
removed. Killing the daemon doesn't unlock anything: the hooks stay pinned in
the kernel until reboot.

---

## 9. Scripting with `-password-stdin`

Never put passwords on the command line (they show in `ps`). Pipe them in:

```bash
printf '%s\n' "$PW" | sudo fsprotect useradd -path ~/vault -password-stdin
printf '%s\n%s\n' "$OLD" "$NEW" | fsprotect passwd -password-stdin           # current, new
printf '%s\n%s\n' "$KEY" "$NEW" | fsprotect recover -password-stdin          # recovery key, new
printf '%s\n' "$PW" | fsprotect -login -password-stdin -- cat ~/vault/a.txt  # rest of stdin goes to the command
printf '%s\n%s\n' "$PW1" "$PW2" | sudo fsprotect stop -password-stdin        # one per user, 'users' order
```

---

## 10. Flag reference

Defaults: `-db /etc/fsprotect/fsprotect.db`, `-socket /run/fsprotect.sock`.

| Command | Flags |
|---|---|
| `check` | `-v` |
| `useradd` | `-user`, `-path`, `-file`, `-allow`, `-allow-apps`, `-allow-users`, `-password-stdin`, `-db`, `-socket` |
| `run` | `-db`, `-socket`, `-log`, `-log-all`, `-log-repeats`, `-allow-raw-disk` |
| `service install` | `-bin`, `-unit`, `-socket`, `-no-start` |
| `service status`, `service uninstall` | `-unit`, `-socket` |
| `login` (`-login`, `--login`) | `-user`, `-all-apps`, `-for DURATION`, `-password-stdin`, `-socket`, `-- command [args...]` |
| `logout` (`-logout`, `--logout`) | `-user`, `-socket` |
| `addpath` | `-user`, `-path`, `-file`, `-allow`, `-allow-apps`, `-allow-users`, `-password-stdin`, `-db`, `-socket` |
| `addfile` | `-user`, `-file` (`-path` is an alias), `-allow`, `-allow-apps`, `-allow-users`, `-password-stdin`, `-db`, `-socket` |
| `rmpath` | `-user`, `-path`, `-file`, `-password-stdin`, `-db`, `-socket` |
| `updatepath` | `-user`, `-old` with `-new`, or `-path`/`-file`; `-allow`, `-allow-apps`, `-allow-users`, `-password-stdin`, `-db`, `-socket` |
| `users` | `-db`, `-socket` |
| `passwd` | `-user`, `-rotate-key`, `-password-stdin`, `-db`, `-socket` |
| `recover` | `-user`, `-password-stdin`, `-db`, `-socket` |
| `userdel` | `-user` (required), `-password-stdin`, `-db`, `-socket` |
| `reload` | `-socket` |
| `stop` | `-password-stdin`, `-socket` |
| `help` (`-h`, `--help`) | general help; `fsprotect COMMAND -h` for a command |

`-db` is used only while the daemon isn't running. Then commands edit the
database file directly:
- `passwd`, `recover` and `userdel` still check the password.
- Path edits need only root, since root can edit the file anyway while
  nothing is protected.

---

## 11. Errors and fixes

| Error or symptom | Fix |
|---|---|
| `login refused: user "..." belongs to linux uid 1000 (caller uid is 0)` | Run `login` without `sudo`. |
| `login -all-apps as root would unlock for every root process` | Run it as your own user, without `sudo`. |
| An app can't open files in the vault (Dolphin → Kate, VS Code, another terminal) | It runs outside your session. Start it from the session (`fsprotect -login -- APP`), or use `fsprotect -login -all-apps -for 1h`. |
| `login refused: it is being traced ...` | Run `fsprotect login` without `strace`/`gdb` attached from outside a session. |
| `-for works only with -all-apps` | Add `-all-apps`, or drop `-for`. |
| `cannot reach the fsprotect daemon at /run/fsprotect.sock` | Start it: `sudo fsprotect run`, or `sudo systemctl start fsprotect`. |
| `... is already protected for another vault or for fsprotect itself` | One inode belongs to one vault user. Choose another path. |
| `... is already protected by user "..."`, `... overlaps with ...` | Another vault user protects that path, a folder around it, or the same file. |
| `refusing to protect /etc: locking it would break the system` | System folders can't be protected; protect a subfolder. |
| `unknown access "..."` | Use `none`, `read`, `write`, `create`, `delete`, `rw`, `all`, or a comma list. |
| `reason=path-too-deep` in the log | A path deeper than 256 folders on a protected filesystem. Move deep trees to another filesystem. |
| `systemctl disable fsprotect` says `Access denied` | By design. Run `sudo fsprotect stop` first. |
| The package refuses to upgrade or be removed | Run `sudo fsprotect stop` first. |
| `systemctl stop fsprotect` is refused | By design. Use `sudo fsprotect stop`. |
| `fsprotect is installed from a package` from `service install` | Use the package manager. |
| `protection from an earlier fsprotect daemon is still active` | The earlier daemon was killed and its hooks are still pinned. Folders stay locked until reboot. |
| Snap apps (Firefox, VS Code, Multipass) fail with `[TAMPER] unmount of mount id=... ("/") refused` | Fixed in the current build: private/slave copies in other mount namespaces are allowed to unmount. Stop the old daemon (`sudo fsprotect stop`), install the updated package, and start it again. |
| Nothing is blocked | Run `fsprotect check`; every line must say `ok`. See [section 1](#1-check-your-system). |
