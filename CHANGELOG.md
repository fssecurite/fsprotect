# Changelog

All notable changes to fsprotect. Versions follow the package versions in
`packaging/`.

## Unreleased

### Added
- **The boot service can't be disabled without the password.** While the
  daemon runs and the service is enabled, disabling, masking, editing,
  overriding, replacing or deleting it is refused, for root too, until
  `fsprotect stop`. Before, `systemctl disable` and a reboot removed all
  protection.
- The daemon warns at start when the service isn't enabled.
- Packages refuse to upgrade or be removed while protection is active.
- Per-path `-allow-apps` (executable allowlist checked by real binary inode,
  e.g. `-allow read -allow-apps nginx,nano`) and `-allow-users` (Linux
  username/UID allowlist, e.g. `-allow-users www-data`) on `useradd`,
  `addpath`, `addfile`, and `updatepath` (no time limit; distinct from
  `login -all-apps -for`). Use `none` to clear restrictions.
- Per-category audit logs under `/var/log/fsprotect/` (`mode 0600`):
  `fsprotect.log` (combined), `allowed.log`, `blocked.log`, `tamper.log`, and
  `actions.log` (`[AUTH]` and `[ADMIN]`). All are rotated weekly by
  `/etc/logrotate.d/fsprotect`.

### Changed
- **Documented kernel requirement is now Linux 5.17.** The separate build for
  5.8–5.16 was refused by the kernel as too large when tested, so those
  versions are no longer listed as supported.
- **Password hashes are Argon2id** (3 passes, 64 MiB, 4 lanes; RFC 9106)
  instead of PBKDF2-SHA256. A copied database is far more expensive to attack
  with graphics cards, and a check takes about 50 ms instead of 160 ms.
- **Breaking:** PBKDF2 hashes are no longer read. A database from an earlier
  version is refused at start, with a message: stop the daemon
  (`sudo fsprotect stop`), move `/etc/fsprotect/fsprotect.db` away, update,
  and create the users and paths again with `useradd`.
- At most 2 password checks run at once (each needs 64 MiB for a moment). The
  memory is returned to the system right after.
- Build commands strip the binary (`-trimpath -ldflags="-s -w"`).

### Security
- **Passwords are wiped from memory.** The daemon reads each request into a
  buffer it owns, decodes passwords into byte buffers (never Go strings), and
  zeroes both when the request is done. The CLI reads passwords the same way.
- `logout` no longer reveals which vault users exist or their Linux UID.
- Move-triggered rescans are at most one per 10 seconds.
- **Log flooding:** any local user could fill the disk through `logout`, which
  needs no password and logged every call with the name as sent (up to 64 KB).
  A `logout` with nothing to lock is no longer logged, and impossible user
  names are refused before they reach the log.
- A crash while handling one request no longer ends the daemon, which would
  have blocked all logins until a reboot.
- The limit of 2 hashes at once, and returning their memory, now also cover
  `useradd`, `passwd` and `recover`.
- The first login after start no longer shows, by its duration, that a user
  name doesn't exist.

### Fixed
- Less noise in the log: systemd's journal service looking up the daemon is no
  longer reported as tampering (one note per start), and use of fsprotect's
  own program and socket no longer appears as `[ALLOWED]`. The access is
  still refused or allowed as before.
- `systemctl stop` and `restart` are refused with a clear message. Before,
  systemd showed the service as dead while it was still running and
  protecting, and couldn't start it again.
- `fsprotect stop` returned before the hooks were detached, so a `systemctl
  disable` or an update right after it could fail.
- **RPM:** the install and removal scripts ran at the wrong time (the
  after-install script ran before the files were there).
- **Over the connection limit**, commands show the daemon's message instead of
  `broken pipe`.
- **Snap apps and systemd sandboxes on Ubuntu 26.04 (Firefox, VS Code,
  Multipass, `rtkit-daemon`, `systemd-localed`, `power-profiles-daemon`):**
  `guard_umount` previously blocked unmounts of private/slave copies of `/` and
  `/sys` inside other mount namespaces. It now blocks only the host's own
  mounts (`guarded_mounts`) and shared copies (`MNT_SHARED`) that could
  propagate back to the host, allowing private/slave namespace unmounts.
- **Nested and renamed `-allow-apps`/`-allow-users` rules:** every restricted
  ancestor along the path is now checked (AND semantics); cross-directory
  renames involving restricted paths require an authorized session even when
  masks match; atomic replacement of a restricted file marks the new inode
  restricted (fail-closed) and triggers a rescan; `guard_rename` emits at most
  one `[ALLOWED]` line per permitted rename.
- **Map capacity and hygiene:** raised `app_rules` and `user_rules` to `65536`
  entries; added a mutex and throttled stderr warnings to `auditLogWriter`;
  validated `Apps` (absolute paths) and `AllowUsers` (no invalid UID) in
  `loadDB`; handled quoted `ExecStart=` paths in `boot.go`; wiped CLI password
  buffers across `cmdLogin`, `readNewPassword`, `cmdUseradd`, `cmdUserdel`,
  `runPathEdit`, and `cmdStop`; cleaned up newly created unit files on
  `systemctl` failure in `service install`; warned once if `CLOCK_BOOTTIME`
  fails; and called `debug.FreeOSMemory()` only when no other Argon2id hash is
  active.

### Dependencies
- Added `golang.org/x/crypto` v0.60.0 (Argon2id); `golang.org/x/sys`
  v0.43.0 → v0.50.0.

## 1.0.1 (2026-12-22)

### Added
- `fsprotect -login -all-apps -for DURATION` locks an all-apps unlock again by
  itself (up to 31 days). The kernel enforces the deadline (`unlock_expiry`
  map, boot clock), and the daemon also clears expired unlocks.
- `/etc/logrotate.d/fsprotect` in the packages: weekly, 8 weeks kept.

### Changed
- **Packages install to the standard locations:** `/usr/bin/fsprotect` and
  `/usr/lib/systemd/system/fsprotect.service` (was `/usr/local/bin` and
  `/etc/systemd/system`). The unit is no longer a config file, so upgrades
  update it.
- **Upgrading from 1.0.0:** the old unit is removed, or kept as
  `.dpkg-bak`/`.rpmsave` if you edited it.
- **`service install`** refuses on a system where the package is installed.

### Fixed
- `sudo fsprotect -login -all-apps` is refused for a vault user not bound to
  uid 0. It would have unlocked for every root process.
- **Shutdown race:** after `stop`, the daemon could close its kernel maps
  while a request or change was still in flight.
- **Package upgrades** failed while the daemon was running, because the
  install script's `chmod` of the locked `/etc/fsprotect` failed.
- **Package build:** forces `umask 022`; `dist/` and the packages were
  world-writable.

## 1.0.0 (2026-12-22)

First release.
- **Protection:** kernel-enforced for folders and files, root included; 23
  kernel hooks.
- **Self-protection:** against signals, ptrace, access to its kernel objects,
  unmounting the pins (also from other mount namespaces), raw disk reads,
  and kernel programs attached to its own guard hook.
- **Vault users:** separate passwords, one-time recovery keys, Linux UID
  binding, `-allow` sharing (`read`, `write`, `create`, `delete`).
- **Unlocking:** per-process sessions, and opt-in all-apps unlocks
  (`logout` to lock).
- **Hardened sessions:** core dumps off, `LD_PRELOAD`/`LD_AUDIT` dropped, no
  tracing, core-dumping signals or limit changes from outside, and no logins
  for traced or already-exited processes.
- **Kernel support:** one binary for Linux 5.8–7.x that adapts to the running
  kernel, with a bounded-loop build for 5.8–5.16. `fsprotect check`
  reports compatibility.
- **Operations:** systemd service, deb and rpm packages, audit log with
  repeat folding.
