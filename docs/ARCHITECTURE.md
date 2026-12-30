# fsprotect architecture

[← README](../README.md) · [User manual](../USER_MANUAL.md) · [Security](../SECURITY.md)

How fsprotect enforces folder and file protection inside the Linux kernel, and
how the daemon, the client and the kernel guard fit together.

## Components

| Part | Role |
|---|---|
| Kernel guard | 23 kernel hooks that decide every protected operation, and the tables they read |
| Daemon (`fsprotect run`) | Loads and pins the guard, fills its tables, serves the socket, logs events |
| User database | JSON file `/etc/fsprotect/fsprotect.db`; Argon2id hashes; path ownership rules |
| Client / CLI | `login`, `logout` and every management command; talks to the daemon over a unix socket |
| Service | systemd unit, `Type=notify`, starts before user logins |

## The access decision

Every protected folder or file is an **inode key**, `(filesystem device,
inode number)`, in the guard's table of protected inodes. Each key has a
64-bit **mask**:

| Bits | Meaning |
|---|---|
| 0–59 | vault user ids allowed (normally exactly one: the owner) |
| 60 | `create`: anyone may create entries |
| 61 | `delete`: anyone may delete entries |
| 62 | `read`: anyone may open for reading |
| 63 | `write`: anyone may open for writing, truncate, change times, connect to sockets |

On a guarded operation, the kernel **walks** from the file involved up through
its parent folders to the filesystem root, ANDing the masks of every
protected inode it meets. Then:

```
if no protected inode on the path        -> allow
if the caller is the daemon              -> allow
if mask has the caller's session bit,
   or a bit unlocked for the caller's UID (all-apps, not expired) -> allow
if the operation needs only bits that mask grants everyone,
   and the program and UID pass -allow-apps and -allow-users       -> allow
otherwise                                -> Operation not permitted, and an event to the log
```

These cases fail closed:
- **Too deep:** the walk didn't reach the root within 256 levels.
- **Disconnected:** a file opened by handle (`open_by_handle_at`) whose
  folders the kernel doesn't know yet.

Two details keep this fast and correct:
- **Filesystem filter:** the guard keeps a list of the filesystems that hold
  at least one protected inode. On every other filesystem (procfs, sysfs,
  pipes, most tmpfs) an operation is decided after one lookup.
- **Hard links:** the walk starts at the file's own inode, so a file with
  several names is checked against its own entry under every name.

## What the guard checks (23 hooks)

| Operation | Allowed outside the session with | Notes |
|---|---|---|
| Open a file or folder | `read` / `write`, by open mode | Also refuses raw block devices under protected filesystems, and checks the real file behind an overlayfs open |
| Create a file, folder, symlink or device node | `create` | |
| Delete a file or folder | `delete` | |
| Rename or move | `delete` on the source, `create` on the target (`+delete` if replacing) | Moving out of a vault needs the session. A replaced protected file passes its protection on (atomic saves). A file moved in with other hard links is recorded. A folder moved in triggers a rescan (at most one every 10 seconds, so a stream of moves can't keep the daemon busy). |
| Hard link | owner-only source, `create` on the target | The new name's inode is recorded; refused if it can't be |
| Change attributes | `write`; `chmod`/`chown` owner-only | |
| Mount on or inside a protected folder | owner-only | |
| Connect or send to a unix socket inside one | `write` | |
| Free a deleted inode | — | Drops its entry on ext4, XFS and F2FS, where inode numbers are unique |
| Signals | — | None to the daemon; no core-dumping signals to a session from outside it |
| Resource limits | — | No changes to the daemon's, or to a session's from outside |
| Tracing and `/proc` inspection | — | Not of the daemon, nor of a session from outside |
| Access to the guard's own kernel objects | — | No handles on its programs, tables or links, and no foreign program on the hook that guards them |
| Lookups in the pin folder | — | Keeps its pinned hooks from being opened |
| Unmount | — | Not the host's pin filesystem or any mount above it, nor shared copies that could propagate back from another mount namespace. Private/slave copies in other mount namespaces (`snap-confine`, systemd sandboxes, containers) are allowed. |
| Process start | — | A child inherits its parent's session |
| Process exit | — | The session ends when the last thread exits |

## Kernel tables

| Table | Key → value | Size |
|---|---|---|
| protected inodes | inode key → mask | 65536 |
| protected filesystems | filesystem device → 1 | 256 |
| sessions | process id → vault user id | 65536 |
| daemon | process id → 1 | 64 |
| all-apps unlocks | Linux UID → mask of vault users unlocked with `-all-apps` | 1024 |
| unlock deadlines | Linux UID → deadline of that unlock | 1024 |
| raw devices | block device → 1 | 64 |
| guarded mounts | mount id → 1 (the pin filesystem and every mount above it) | 32 |
| guarded mountpoints | inode key of the folder each guarded mount sits on | 32 |
| guarded objects | the guard's own programs, tables and links | 128 |
| app-restricted inodes | inode key → 1 | 4096 |
| app rules | (target inode, executable inode) → 1 | 65536 |
| user-restricted inodes | inode key → 1 | 4096 |
| user rules | (target inode, Linux UID) → 1 | 65536 |
| guarded folders | inode key of each folder the boot service depends on → may not be moved / no new `fsprotect.service` in it | 256 |
| events | ring buffer of all logged and refused operations | 256 KiB |

## Sessions and unlocks

1. **Login:** `fsprotect -login` sends the password over
   `/run/fsprotect.sock`. The daemon gets the caller's PID and UID from
   `SO_PEERCRED`, which the kernel fills in.
2. **Grant:** the daemon holds a pidfd for the caller, checks the Argon2id
   hash, and adds the caller's PID to the sessions table. It drops the session
   again if the caller exited meanwhile, or is traced from outside the session.
3. **Exec:** the client `execve`s your shell, which keeps the PID, so the
   session carries over. Children inherit it when they start. Exit removes it
   before the PID can be reused.
4. **All-apps:** `-all-apps` sets the user's bit for your UID instead. With
   `-for`, a deadline on the boot clock (which counts suspend) is stored too,
   and the kernel enforces it itself. The daemon also clears each expired
   unlock within a second.

## The daemon

**Start-up order (`fsprotect run`):**
1. Load and validate the user database.
2. Claim the socket. If another daemon answers on it, stop here.
3. Check the kernel. This picks the full or the bounded-loop build, and adapts
   to the running kernel's layout.
4. Prepare the pin folder. If it exists but can't be read, an earlier daemon's
   hooks are still active, and it refuses to start.
5. Load the guard, passing the host mount namespace inode (`/proc/self/ns/mnt`) so private/slave copies in other mount namespaces can unmount safely.
6. Record the guarded mounts and mountpoints.
7. Resolve every protected path to inode keys, with the hard-linked files and
   nested mounts inside folders. Fill the protected inodes, protected
   filesystems and raw devices tables. fsprotect's own database folder, pins
   and socket are locked as well.
8. Record the guard's own objects, attach the 23 hooks, and pin them.
9. Exempt itself from the OOM killer, then serve the socket, read events, and
   notify systemd (`READY=1`).

**Changes** (`useradd`, `addpath`, `rmpath`, `userdel`, ...) are planned on a
copy of the database:
- New table entries go in before any are removed, so nothing is briefly
  open. The database is saved last, and a failure at any step restores the
  previous rules.
- Protection only shrinks when the owner removes a path, changes its access or
  deletes the account (all with the password), or when the kernel frees a
  deleted inode.
- A path whose inode another vault already protects is refused.
- Moving a parent folder or mounting over a path never releases the inode it
  protected.

**Self-protection:**
- **Signals:** the daemon ignores the signals that still reach it; `SIGHUP`
  rescans.
- **Pinned hooks:** if the daemon is killed anyway (OOM, `cgroup.kill`), the
  hooks stay pinned and folders stay locked until reboot.
- **Stopping:** only `fsprotect stop` with every user's password detaches them.

## Kernel compatibility

- **No per-kernel build:** one binary runs on Linux 5.17 and newer (tested on 7.0). At start
  it reads the running kernel's own type information and adapts to its
  internal layout.
- **Two builds inside:** kernels 5.17 and newer get the full-depth walk (256
  levels). The bounded walk (48 levels) for 5.8–5.16 is experimental: the
  kernel refused it as too large when last tested.
- **Checks:** `fsprotect check` reports every requirement, and `run` and
  `service install` refuse a kernel that fails one.

## Socket protocol

`/run/fsprotect.sock` (mode 0666) carries one JSON request and one JSON reply
per connection. Requests are limited to 64 KiB and 10 seconds. Non-root
callers may hold 4 connections each, 64 in total.

| Op | Allowed for |
|---|---|
| `login`, `logout`, `passwd`, `recover` | anyone (with the password or recovery key, where needed) |
| `users`, `useradd`, `reload` | root |
| `addpath`, `rmpath`, `updatepath`, `userdel` | root, with that user's password |
| `stop` | root, with every user's password |

**Password checks:**
- They run one at a time per caller UID and per user name, and at most 2 at
  once overall.
- Each failure waits one second.
- An unknown name costs as much time as a real one.

## User database

`/etc/fsprotect/fsprotect.db` is a plain JSON file, mode 0600, written
atomically. While the daemon runs, its folder is locked to the daemon, root
included.

Each user stores:
- `id` and `name`, and optionally the bound Linux `uid`;
- the Argon2id `salt`/`hash` of the password (3 passes, 64 MiB, 4 lanes,
  16-byte salt);
- the same for the recovery key;
- `paths`, and `access` (`-allow` per path).

Passwords and recovery keys are never stored. The file isn't encrypted: the
daemon must read it at boot, before anyone logs in.

## Building

```bash
CGO_ENABLED=0 go build -mod=vendor -trimpath -ldflags="-s -w" -o fsprotect .   # the generated objects are checked in
GOFLAGS=-mod=mod go generate                         # after editing the kernel guard's C source (needs clang)
go test -mod=vendor -race ./...
```
