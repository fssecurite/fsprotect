# Security model of fsprotect

[← README](README.md) · [Architecture](docs/ARCHITECTURE.md) · [FAQ](FAQ.md)

fsprotect protects folders and files on a **running** Linux system against
processes that don't hold a session for them: other users, malware under your
own account, and root. This page lists exactly what that covers and what it
doesn't.

## Reporting a vulnerability

Please report security problems privately, through the repository's private
vulnerability reporting (on GitHub: *Security → Report a vulnerability*), not
in a public issue. Include the kernel version (`uname -r`), the output of
`fsprotect check -v`, and the steps to reproduce.

## What fsprotect stops

These hold for every process without a session for the path, **root
included**.

**Protected files and folders**
- **Access:** opening, reading, writing, truncating, creating, deleting,
  renaming, hard-linking, `chmod`/`chown`, and listing folders.
- **Indirect routes:**
  - hard links, whether made before or after protection, or before a file was
    moved in;
  - opens by file handle (`open_by_handle_at`);
  - opens through an overlayfs mounted on a vault.
- **Mounting** on or inside a protected folder.
- **Unix sockets** inside a protected folder: connecting or sending to them.
- **The raw disk:** reading the block device under a protected filesystem
  (`dd`, `debugfs`).

**The daemon and its kernel guard**
- **Disabling the boot service.** While the daemon runs and the service is
  enabled, nobody can disable, mask, edit, override, replace or delete the
  service or its program (`systemctl disable` says "Access denied"). It takes
  `sudo fsprotect stop`, with every vault user's password, first.
- Signals from other processes (`kill`, `pkill`, `systemctl stop`), ptrace
  and `/proc` inspection, and resource-limit changes.
- Getting a handle on its kernel programs or tables, or attaching a kernel
  program of one's own to the hook that guards them, which could switch that
  check off.
- Lookups in its pin folder, and unmounting the host's pin filesystem or any
  mount above it (or shared copies in another mount namespace that could
  propagate an unmount back). Private/slave copies in other mount namespaces
  are allowed because Linux does not propagate their unmounts to the host.
- Reading or editing the user database while it runs.
- Stopping protection without every vault user's password. Removing a path or
  deleting a user without that user's password.
- Claiming another vault's folder or file (or a hard link to it) for a new
  user.

**Sessions**
- Tracing or inspecting a session from outside it, sending it core-dumping
  signals, or changing its limits. Sessions start with core dumps off and
  without `LD_PRELOAD`/`LD_AUDIT`.
- Getting a session without the password. The daemon grants it to the
  process that asked, only while that process still runs (a reused PID gets
  nothing), and not if it's traced from outside the session.
- **Password guessing:** checks run one at a time per caller UID and per
  user name, at most 2 at once, and each failure waits a second. The hashes
  are Argon2id (3 passes, 64 MiB, 4 lanes; RFC 9106), so a copied database
  is expensive to attack with graphics cards.
- **Passwords in memory:** the daemon reads each request into a buffer of its
  own and wipes it, and the passwords decoded from it, when the request is
  done. The CLI likewise wipes password buffers after use. (The hash
  functions' own transient state can't be wiped.)

**If the daemon dies anyway**, the hooks stay pinned in the kernel and the
folders stay locked until reboot.

## What it can't stop

Root controls a running Linux system completely. fsprotect closes the direct
routes; these remain:

| Route | Mitigation |
|---|---|
| Loading a kernel module, or writing kernel memory | Secure Boot with kernel lockdown (`lockdown=integrity`): only signed modules |
| Starting this system without fsprotect: recovery mode, other kernel options, another default boot target, or a root service that runs before it | Firmware and boot loader passwords make it harder; only encryption of the vault prevents it |
| Booting another system, or reading the disk on another machine | Full-disk encryption (LUKS), or fscrypt/gocryptfs on the vault |
| Stacking a new block device on the disk (device-mapper, md, loop) and reading or mounting it; NVMe/SCSI passthrough devices; `btrfs send` | Encryption |
| Capturing your password: keylogging, a fake `fsprotect` in your `PATH`, reading your terminal | Type the password only on a machine you trust |
| Kernel programs or open files root set up **before** the daemon started | Start fsprotect at boot (the service) |
| Mounting over a folder **above** a vault, to show a fake one | `findmnt` shows such a mount |
| Reading kernel memory with tracing tools (`/proc/kcore`, kprobes) | `lockdown=confidentiality`, but that also blocks helpers fsprotect needs |
| Killing the daemon through kernel paths (OOM, `cgroup.kill`) | Denial of service only: folders stay locked, but logins stop until reboot |

**While an `-all-apps` unlock is active**, every process of that Linux UID
can use the vault, including malware under your account, and root after
switching to your UID. Use a short `-for` limit.

**`-allow-apps` and `-allow-users` narrow sharing; they don't stop root.** They
check every restricted ancestor along the path (so nested restrictions are
ANDed), matching the running binary's inode and/or UID. Atomic replacement of a
restricted file carries the restriction marker over to the new inode (fail-closed)
and triggers a rescan so the allowlists are synced automatically. Root can
still switch to an allowed UID, and whoever starts an allowed program can
influence it (its arguments, environment or plugins). Use them to keep ordinary
programs and users out.

**Your account's startup files:** anything that can write your shell startup
files (`~/.bashrc`) can run code in your next session.

## Other limits

- **Metadata:** `stat` on a known name works, and so do extended attributes
  and symlink targets. Names can leak through `inotify`/`fanotify`,
  `/proc/net/unix` and btrfs ioctls, though folder listings are blocked.
- **Extended attributes and ACLs** aren't hooked. For a path with
  `-allow read` or `write`, the file's owner can widen who gets that access
  with `setfacl`.
- **btrfs:** inode numbers repeat across subvolumes. An unrelated file in
  another subvolume may be locked too (it never leaks). Entries of deleted
  files stay until restart.
- **Deep paths:** paths deeper than 256 folders on a
  filesystem holding a vault are refused.
- **Map size:** 65536 protected inodes, including the hard-linked files inside
  vaults.
- **Up to 60 vault users.**

## Recommended setup

1. Enable **Secure Boot**, so the kernel runs in lockdown `integrity` mode.
2. Use **full-disk encryption**, to protect data at rest.
3. Install fsprotect as a **service**, so protection starts before any login.
4. Choose vault passwords **different from Linux passwords**, and store the
   recovery key offline.
5. If an administrator created your vault user, run
   `fsprotect passwd -rotate-key` yourself.
6. Prefer **session logins**; use `-all-apps` only with `-for`.
7. When sharing a path with a service via `-allow`, narrow it with
   `-allow-apps` and `-allow-users` (and run `sudo fsprotect reload` after
   upgrading a listed binary).
8. Keep `-allow-raw-disk` off.
