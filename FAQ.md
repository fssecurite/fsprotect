# fsprotect FAQ

[← README](README.md) · [User manual](USER_MANUAL.md) · [Security](SECURITY.md)

## What is fsprotect?

fsprotect is a free, open-source command-line tool that locks folders and files
on Linux with a password. While it runs, the kernel answers every program that
hasn't logged in with `Operation not permitted`, including programs running as
root. You unlock with `fsprotect -login` and your vault password.

## How do I password-protect a folder on Linux?

With fsprotect:

```bash
sudo fsprotect useradd -path ~/vault     # choose a vault password; save the recovery key
sudo fsprotect service install           # or: sudo fsprotect run
fsprotect -login                         # unlocked shell; 'exit' locks again
```

From then on `ls ~/vault` fails for everyone, `sudo ls ~/vault` included, until
you log in. See the [user manual](USER_MANUAL.md) for every option.

## Can root read my protected files?

Not through the running system. Root gets `Operation not permitted` on
protected paths like everyone else without a session. Root also can't stop
the daemon, detach its kernel hooks, edit its database or read the raw disk
under the folder.

Root can still get in by:
- loading a kernel module (prevent it with Secure Boot and kernel lockdown);
- rebooting into another system, or reading the disk on another machine
  (prevent it with disk encryption);
- capturing your password as you type it.

While you have an `-all-apps` unlock active, root can also switch to your
Linux user. See [SECURITY.md](SECURITY.md).

## Can fsprotect protect my files from ransomware or malware?

Yes, while the folder is locked. A program running under your own account, or
as root, can't read, change, encrypt or delete files in it without a session.
While you are logged in, anything you start from that session has access, and
with `-all-apps` every program of your account does. It isn't a backup: keep
one.

## Is fsprotect encryption?

No. It is access control enforced by the kernel. Files are stored unchanged,
so there is no encryption overhead and no key whose loss destroys them. But a
powered-off disk can be read elsewhere. For data at rest, use it together with
LUKS full-disk encryption, fscrypt or gocryptfs.

## How is fsprotect different from chmod, AppArmor or SELinux?

- **`chmod 700`** keeps other non-root users out, but root and malware under
  your own account can still read everything.
- **AppArmor, SELinux and Landlock** confine programs to policies an
  administrator writes. Root can change or disable those policies.
- **fsprotect** locks specific folders behind a password that root doesn't
  know, enforces it in the kernel, and protects itself against root stopping
  it.

## fsprotect or VeraCrypt, gocryptfs, LUKS: which one do I need?

They solve different problems, and work well together:

| | fsprotect | LUKS, VeraCrypt, gocryptfs, fscrypt |
|---|---|---|
| Running computer, folder locked | Closed to everyone, root included | Closed until mounted or unlocked |
| Running computer, folder in use | Closed to everything outside your session | Usually open to root, and to every program of your account |
| Computer off, or disk stolen | **Readable** | **Unreadable** |
| Lost password and key | Files can still be recovered | Files are gone |

## Is my vault password the same as my Linux password?

No, and it shouldn't be. Vault passwords are separate and stored only as
salted Argon2id hashes in `/etc/fsprotect/fsprotect.db`. So `sudo passwd
alice`, which resets your Linux password, doesn't open your vault.

## What if I forget my vault password?

Run `fsprotect recover` and enter the one-time recovery key printed when your
vault user was created. You set a new password and get a new key; the old key
stops working.

If both are lost:
1. Boot into recovery mode.
2. Run `systemctl disable fsprotect`, then reboot.
3. Edit the user database (JSON).

## Which Linux kernels and distributions does fsprotect support?

Linux **5.17 or newer** on x86_64 or arm64, with kernel type information and
kernel hook support switched on. It isn't tied to a distribution: packages are
built as `.deb` (Debian, Ubuntu) and `.rpm` (Fedora, RHEL, openSUSE), and the
static binary runs elsewhere. It adapts to the running kernel when it starts,
so there's no rebuild per kernel. It has been tested on Linux 7.0.

Linux 5.8–5.16 has a separate build that is experimental and currently not
expected to work.

Run `fsprotect check` to see whether your kernel qualifies.

## Why does `fsprotect check` say "kernel hook support active" failed?

Kernel hook support is built into your kernel but not switched on. The check
prints the exact kernel command-line setting to add. Put it in
`GRUB_CMDLINE_LINUX` in `/etc/default/grub`, run `sudo update-grub` (or
`grub2-mkconfig`), and reboot.

## Can I protect a single file, not just folders?

Yes: `sudo fsprotect useradd -file ~/notes/keys.txt`, or `addfile` for an
existing vault user. Hard links to the file are protected as well.

## How do I use protected files in desktop apps like Dolphin, Kate or VS Code?

A desktop app often runs outside the shell you unlocked: Dolphin opens Kate
through D-Bus, and VS Code may already be running. Either start the app from
the session (`fsprotect -login -- kate FILE`), or unlock for all apps of your
Linux user for a while:

```bash
fsprotect -login -all-apps -for 1h
fsprotect logout     # to lock earlier
```

## Does the all-apps unlock expire?

With `-for`, yes. `-for 30m`, `1h`, `8h` (up to 31 days) lock again by
themselves. The kernel enforces the deadline even if the daemon were gone,
and it counts time during suspend. Without `-for`, the unlock lasts until
`fsprotect logout` or a daemon restart.

## Can other users read my files if I want them to?

Yes, with `-allow`. For example, `sudo fsprotect addpath -path ~/shared
-allow read` lets everyone outside your session read the folder (normal Linux
permissions still apply). The values are `read`, `write`, `create`,
`delete`, `rw`, `all` and `none`. You can also restrict `-allow` to specific
executables with `-allow-apps nginx,nano` (checked by real binary inode) and/or
specific Linux users with `-allow-users www-data` (use `none` to clear).
After upgrading an allowed binary, run `sudo fsprotect reload`. `chmod` and
`chown` always stay with your session.

## Can I let only one program, like nginx, read a folder?

Yes:

```bash
sudo fsprotect addpath -path /etc/nginx -allow read -allow-users www-data -allow-apps nginx
```

Now `cat` and `vim` are refused there. The check is on the program file that
runs, not on who controls it, so root can still make an allowed program read
the files for them. List only the programs you need, and don't treat it as
protection against root.

## Can root disable fsprotect and reboot to get at my files?

Not with `systemctl disable`: while fsprotect runs, disabling, masking or
deleting its service is refused until `sudo fsprotect stop` gets every vault
user's password. Root can still boot the machine without it (recovery mode,
other kernel options, another system). Only encrypting the files stops that.

## Why does `systemctl disable fsprotect` say "Access denied"?

By design: otherwise root could switch protection off by disabling the service
and rebooting. Stop it with the password first:

```bash
sudo fsprotect stop
sudo systemctl disable fsprotect
```

## How do I uninstall or update fsprotect?

Run `sudo fsprotect stop`, then `sudo apt remove fsprotect` (or `sudo dnf remove
fsprotect`), or install the newer package. Without the stop, both are refused.
Your files stay where they are.

## Does protection survive a reboot?

Yes, when installed as a service (`sudo fsprotect service install`, or the
deb/rpm package). The daemon starts before user logins and protects
everything again. Without the service, protection is off after a reboot
until you run `sudo fsprotect run`.

## How do I stop fsprotect?

Run `sudo fsprotect stop` and enter every vault user's password.
`systemctl stop`, `kill` and Ctrl-C are refused on purpose. Even if the daemon
is killed some other way, the folders stay locked until reboot.

## What happens if I delete or recreate a protected folder?

Protection is tied to the folder itself (its inode), not its name. A deleted
folder can't be deleted from outside the session in the first place. If you
delete and recreate it from your session, run `sudo fsprotect reload` to
protect the new one. Remove a path you no longer want with `sudo fsprotect
rmpath`, which also works for paths that no longer exist.

## Does fsprotect slow down my system?

Barely. Each file operation on a filesystem without protected folders costs
one hash-map lookup in the kernel. On a filesystem with a vault, the check
walks up the path's folders (usually a handful of levels). Each login costs
a deliberately expensive password hash: about 50 ms and 64 MiB of memory for a
moment.

## How do I see who tried to open my files?

Read the log with `sudo journalctl -u fsprotect`, or in `/var/log/fsprotect/`:

- `fsprotect.log`: combined log of all events and daemon messages.
- `allowed.log`: `[ALLOWED]` permitted attempts on your vaults (off with `-log-all=false`).
- `blocked.log`: `[BLOCKED]` refused file operations, with the process, UID and file name.
- `tamper.log`: `[TAMPER]` attempts on fsprotect itself.
- `actions.log`: `[AUTH]` logins/logouts and `[ADMIN]` changes.

Identical events within a minute are folded into one line. All files are mode
`0600` and rotated weekly.

## Is fsprotect safe to install on a server?

Test first:
- **Raw disk tools:** while it runs, the disk under a protected folder can't
  be read raw. `fsck`, `blkid` and some bootloader updates fail for that
  disk, so stop protection (`sudo fsprotect stop`) before such upgrades.
- **System folders:** `/`, `/etc`, `/usr` and the like can't be protected.
- **NFS:** an NFS server exporting a filesystem with a vault may see opens
  by file handle refused.

## Does fsprotect have a graphical interface?

No. It is a command-line tool with a background service. Desktop apps can use
protected files through `-all-apps`.

## What technology is fsprotect built with?

- **Kernel guard:** C, compiled with clang: 23 kernel hooks covering file
  access, process control, mounts and fsprotect's own protection.
- **Daemon and CLI:** Go.
- **Storage:** a JSON user database with Argon2id password hashes.
- **Packaging:** systemd, deb and rpm.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## What license is fsprotect under?

GPL-2.0-only.
