//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EPERM 1

/* How many dentries we walk up looking for protected inodes. A path nested
 * deeper than this cannot be checked, so access to it is denied.
 * Kernels >= 5.17 use bpf_loop() (256 levels); older kernels (< 5.17) use a
 * bounded walk (48 levels). */
#define MAX_DEPTH 256
#define LEGACY_MAX_DEPTH 48

/* Vault user ids are bit positions in a protected inode's mask. The top two
 * bits say what everyone outside the owner's session may do there; the usual
 * Linux permissions still decide who among them gets it. Masks are ANDed
 * along the path, so every protected folder above a file must allow it too. */
#define MAX_VAULT_USERS 60
#define ALLOW_CREATE (1ULL << 60)
#define ALLOW_DELETE (1ULL << 61)
#define ALLOW_READ   (1ULL << 62)
#define ALLOW_WRITE  (1ULL << 63)
#define NO_SESSION 0xffffffff

#define FMODE_READ  0x1
#define FMODE_WRITE 0x2
#define ATTR_MODE   (1 << 0)
#define ATTR_UID    (1 << 1)
#define ATTR_GID    (1 << 2)

#define S_IFMT 0170000
#define S_IFDIR 0040000
#define S_IFBLK 0060000
#define MAY_NOT_BLOCK 0x00000080
#define PTRACE_MODE_NOAUDIT 0x04

enum {
	ACT_OPEN = 1,
	ACT_UNLINK = 2,
	ACT_RENAME = 3,
	ACT_SETATTR = 4,
	ACT_CREATE = 5,
	ACT_MKDIR = 6,
	ACT_RMDIR = 7,
	ACT_LINK = 8,
	ACT_SYMLINK = 9,
	ACT_MKNOD = 10,
	/* Tamper attempts against the guard itself. */
	ACT_RAW_DISK = 11,
	ACT_KILL = 12,
	ACT_PTRACE = 13,
	ACT_BPF = 14,
	ACT_UNMOUNT = 15,
	ACT_PIN_LOOKUP = 16,
	/* More file actions. */
	ACT_MOUNT = 17,
	ACT_CONNECT = 18,
	/* More tamper attempts. */
	ACT_SESSION_SIGNAL = 19,
	ACT_RLIMIT = 20,
	ACT_BPF_LOAD = 21,
	/* Not a refusal: a folder was moved into a vault, so its contents need
	 * a rescan for hard links. */
	ACT_MOVED_IN = 22,
	/* Tamper attempt: disabling, masking or moving away the boot service. */
	ACT_SERVICE = 23,
};

/* Flags in guarded_dirs. */
#define DIR_FIXED 1 /* may not be renamed or removed */
#define DIR_UNITS 2 /* systemd unit folder: no new fsprotect.service in it */

/* Signals whose default action dumps core (x86, arm, riscv numbering). */
#define CORE_SIGNALS ((1U << 3) | (1U << 4) | (1U << 5) | (1U << 6) | (1U << 7) | \
		      (1U << 8) | (1U << 11) | (1U << 24) | (1U << 25) | (1U << 31))

/* Filesystems that never give two live inodes one number. */
#define EXT4_SUPER_MAGIC 0xEF53
#define XFS_SUPER_MAGIC  0x58465342
#define F2FS_SUPER_MAGIC 0xF2F52010

enum {
	REASON_NOT_AUTHORIZED = 1,
	REASON_TOO_DEEP = 2,
	REASON_TAMPER = 3,
	REASON_DISCONNECTED = 4, /* opened by file handle; real location unknown */
	REASON_MAP_FULL = 5,     /* couldn't record a new name of a protected file */
	REASON_ALLOWED = 6,      /* allowed attempt logged when log_all_access is set */
};

enum {
	WALK_NONE = 0,         /* no protected inode on the path */
	WALK_FOUND = 1,        /* at least one; mask = AND of their masks */
	WALK_TOO_DEEP = 2,     /* gave up before reaching the filesystem root */
	WALK_DISCONNECTED = 3, /* ended at a dentry cut off from the tree */
};

/* DCACHE_DISCONNECTED has been 0x20 for a long time; newer kernels also have
 * it in enum dentry_flags, which CO-RE reads when present. */
#define DCACHE_DISCONNECTED_OLD 0x20

enum {
	OBJ_PROG = 1,
	OBJ_MAP = 2,
	OBJ_LINK = 3,
};

struct inode_key {
	__u64 dev; /* kernel dev_t of the superblock: MAJOR << 20 | MINOR */
	__u64 ino;
};

struct obj_key {
	__u32 kind; /* OBJ_* */
	__u32 id;
};

struct app_rule_key {
	struct inode_key target;
	struct inode_key exe;
};

struct user_rule_key {
	struct inode_key target;
	__u32 uid;
	__u32 _pad;
};

struct audit_event {
	__u64 target; /* inode; or pid, object, mount id or device for tamper events */
	__u32 pid;
	__u32 uid;
	__u32 session_user; /* vault user id, or NO_SESSION */
	__u8  action;
	__u8  reason;
	__u16 _pad;
	char  comm[16];
	char  name[64];
};

/* Keeps audit_event in BTF so bpf2go generates a matching Go type. */
const struct audit_event *unused_audit_event __attribute__((unused));

/* The bpffs folder holding the pinned links. Set by the daemon before load. */
const volatile __u64 pin_dev = 0;
const volatile __u64 pin_ino = 0;
/* Host mount namespace inode number (/proc/self/ns/mnt). Set by the daemon
 * before load so private/slave copies in other mount namespaces can unmount. */
const volatile __u32 host_mnt_ns_inum = 0;
/* When non-zero, emit [ALLOWED] audit events for permitted attempts too. */
const volatile __u32 log_all_access = 0;

/* From Linux include/linux/mount.h: unmount propagation leaves a mount
 * namespace only when MNT_SHARED is set on the mount being unmounted. */
#define MNT_SHARED 0x1000

/* Hook arguments.
 *
 * Kernels now and then change a hook's arguments: inode_setattr gained a
 * leading idmap in 6.9, the bpf hook a trailing flag in 2025. So the programs
 * don't assume positions. Before loading, the daemon looks up every argument
 * they read in the running kernel's BTF (by name, or by type where the kernel
 * gives no names) and stores its position in the matching arg_<hook>_<name>
 * constant. Constants are frozen once loaded, so the verifier knows each one:
 * of the branches in hook_arg it follows only the one that applies, and sees
 * one plain read at a fixed offset. The defaults are Linux 7.0's layout. */
#define MAX_HOOK_ARGS 8

const volatile __u32 arg_file_open_file = 0;
const volatile __u32 arg_inode_unlink_dentry = 1;
const volatile __u32 arg_inode_rmdir_dentry = 1;
const volatile __u32 arg_inode_rename_old_dentry = 1;
const volatile __u32 arg_inode_rename_new_dentry = 3;
const volatile __u32 arg_inode_setattr_dentry = 1;
const volatile __u32 arg_inode_setattr_attr = 2;
const volatile __u32 arg_inode_create_dentry = 1;
const volatile __u32 arg_inode_mkdir_dentry = 1;
const volatile __u32 arg_inode_link_old_dentry = 0;
const volatile __u32 arg_inode_link_new_dentry = 2;
const volatile __u32 arg_inode_free_security_inode = 0;
const volatile __u32 arg_inode_symlink_dentry = 1;
const volatile __u32 arg_inode_mknod_dentry = 1;
const volatile __u32 arg_task_kill_p = 0;
const volatile __u32 arg_task_kill_sig = 2;
const volatile __u32 arg_ptrace_access_check_child = 0;
const volatile __u32 arg_ptrace_access_check_mode = 1;
const volatile __u32 arg_bpf_cmd = 0;
const volatile __u32 arg_bpf_attr = 1;
const volatile __u32 arg_inode_permission_inode = 0;
const volatile __u32 arg_inode_permission_mask = 1;
const volatile __u32 arg_sb_umount_mnt = 0;
const volatile __u32 arg_sched_process_fork_parent = 0;
const volatile __u32 arg_sched_process_fork_child = 1;
const volatile __u32 arg_sched_process_exit_p = 0;
const volatile __u32 arg_task_setrlimit_p = 0;
const volatile __u32 arg_sb_mount_path = 1;
const volatile __u32 arg_move_mount_to_path = 1;
const volatile __u32 arg_unix_stream_connect_other = 1;
const volatile __u32 arg_unix_may_send_other = 1;

/* BTF ids, in the kernel's BTF, of security_bpf and of the BPF LSM's bpf
 * hook. A program attached to either (fmod_ret returning > 0, or a BPF LSM
 * program returning > 0 before 6.12) could skip guard_bpf. Set by the
 * daemon; 0 if the kernel has no such function. */
const volatile __u32 btf_id_security_bpf = 0;
const volatile __u32 btf_id_bpf_lsm_bpf = 0;

/* Protected inodes -> bitmask of vault user ids allowed through them:
 *  - each user's protected folders and files (one bit),
 *  - files under protected folders that have more than one hard link, so every
 *    name of the file is covered (AND of the masks of the folders they appear in),
 *  - roots of filesystems mounted inside a protected folder,
 *  - the user database folder, pin folder, and socket (mask 0: daemon only). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct inode_key);
	__type(value, __u64);
} protected_inodes SEC(".maps");

/* Superblock devices holding at least one protected inode. A walk can only
 * match inodes of its own filesystem, so on any other filesystem (procfs,
 * sysfs, pipes, most tmpfs) it is skipped. The daemon adds a device before
 * any inode on it; the hooks only ever add inodes on devices already here. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u64);
	__type(value, __u8);
} protected_devs SEC(".maps");

/* Processes (tgid) with unrestricted access: the daemon itself. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u8);
} allowed_pids SEC(".maps");

/* Authenticated processes (tgid) -> vault user id. The daemon adds the login
 * process; children inherit on fork; entries go when the process exits. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u32);
} sessions SEC(".maps");

/* Opt-in UID-wide unlocks (linux uid -> vault user mask). Populated only by
 * "protector login -all-apps"; cleared by "protector logout" or userdel. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u64);
} unlocked_uids SEC(".maps");

/* linux uid -> boot-clock time (ns) after which its unlocked_uids entry no
 * longer counts. Set when every all-apps unlock of that uid was given a time
 * limit (login -all-apps -for 1h), so the unlock ends on time even if the
 * daemon isn't there to clear it. Missing or 0: until logout. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u64);
} unlock_expiry SEC(".maps");

/* Block devices (kernel dev_t) under protected filesystems. Reading them
 * raw would bypass every file check, so only the daemon may open them. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u8);
} raw_devices SEC(".maps");

/* Mount ids that must not be unmounted: the bpffs holding the pins and every
 * mount above it. Unmounting would drop the pins. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32);
	__type(key, __u32);
	__type(value, __u8);
} guarded_mounts SEC(".maps");

/* Mountpoints (the folder a guarded mount sits on) of the guarded mounts.
 * Another mount namespace has copies of the guarded mounts, with other ids,
 * on the same folders; unmounting a copy can propagate back and unmount the
 * original without passing through this hook again. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32);
	__type(key, struct inode_key);
	__type(value, __u8);
} guarded_mountpoints SEC(".maps");

/* The daemon's own BPF programs, maps and links. Nobody else may get a file
 * descriptor for them (which would allow detaching or rewriting them). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 128);
	__type(key, struct obj_key);
	__type(value, __u8);
} guarded_objects SEC(".maps");

/* Protected inodes that restrict -allow access to specific executable
 * binaries. Key: protected inode (dev, ino). Value: 1. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct inode_key);
	__type(value, __u8);
} app_restricted_inodes SEC(".maps");

/* Allowed executable binaries for an app-restricted inode.
 * Key: (protected inode dev/ino, caller executable inode dev/ino). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct app_rule_key);
	__type(value, __u8);
} app_rules SEC(".maps");

/* Protected inodes that restrict -allow access to specific Linux UIDs. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct inode_key);
	__type(value, __u8);
} user_restricted_inodes SEC(".maps");

/* Allowed Linux UIDs for a user-restricted inode. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct user_rule_key);
	__type(value, __u8);
} user_rules SEC(".maps");

/* Folders the boot service depends on -> DIR_* flags. Filled only while the
 * service is enabled. The service's own files (the enable link, the unit, the
 * program) are in protected_inodes, readable by all; this map keeps them from
 * being bypassed: by moving a folder above them, or by a new unit file that
 * masks or overrides the real one. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct inode_key);
	__type(value, __u8);
} guarded_dirs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline __u32 current_tgid(void)
{
	return bpf_get_current_pid_tgid() >> 32;
}

static __always_inline bool is_daemon(__u32 tgid)
{
	return bpf_map_lookup_elem(&allowed_pids, &tgid) != NULL;
}

static __always_inline __u32 session_of(__u32 tgid)
{
	__u32 *user = bpf_map_lookup_elem(&sessions, &tgid);
	return user ? *user : NO_SESSION;
}

static __always_inline __u64 uid_unlock_mask(void)
{
	__u32 uid = (__u32)bpf_get_current_uid_gid();
	__u64 *m = bpf_map_lookup_elem(&unlocked_uids, &uid);
	if (!m)
		return 0;
	__u64 mask = *m;
	__u64 *until = bpf_map_lookup_elem(&unlock_expiry, &uid);
	if (until && *until && bpf_ktime_get_boot_ns() >= *until)
		return 0;
	return mask;
}

static __always_inline void emit(__u8 action, __u8 reason, __u32 session_user,
				 __u64 target, const void *kname)
{
	struct audit_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;

	e->target = target;
	e->pid = current_tgid();
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->session_user = session_user;
	e->action = action;
	e->reason = reason;
	e->_pad = 0;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	if (!kname || bpf_probe_read_kernel_str(&e->name, sizeof(e->name), kname) < 0)
		e->name[0] = '\0';

	bpf_ringbuf_submit(e, 0);
}

static __always_inline void emit_dentry(struct dentry *d, __u32 session_user,
					__u8 action, __u8 reason)
{
	__u64 ino = 0;
	struct inode *inode = BPF_CORE_READ(d, d_inode);
	if (inode)
		ino = BPF_CORE_READ(inode, i_ino);
	emit(action, reason, session_user, ino, BPF_CORE_READ(d, d_name.name));
}

static __always_inline bool caller_exe_allowed(struct inode_key target)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	if (!task)
		return false;
	struct mm_struct *mm = BPF_CORE_READ(task, mm);
	if (!mm)
		return false;
	struct file *exe = BPF_CORE_READ(mm, exe_file);
	if (!exe)
		return false;
	struct inode *ei = BPF_CORE_READ(exe, f_inode);
	if (!ei)
		return false;
	struct app_rule_key rk = {};
	rk.target = target;
	rk.exe.dev = BPF_CORE_READ(ei, i_sb, s_dev);
	rk.exe.ino = BPF_CORE_READ(ei, i_ino);
	return bpf_map_lookup_elem(&app_rules, &rk) != NULL;
}

static __always_inline bool caller_uid_allowed(struct inode_key target)
{
	struct user_rule_key uk = {};
	uk.target = target;
	uk.uid = (__u32)bpf_get_current_uid_gid();
	return bpf_map_lookup_elem(&user_rules, &uk) != NULL;
}

#ifdef LEGACY_WALK

/* Bounded dentry walk for kernels < 5.17 that do not support bpf_loop(). */
static __always_inline int walk(struct dentry *d, __u64 *mask_out,
				__u32 *app_ok_out, __u32 *user_ok_out,
				__u32 *has_restrict_out)
{
	__u64 dev = BPF_CORE_READ(d, d_sb, s_dev);
	if (!bpf_map_lookup_elem(&protected_devs, &dev))
		return WALK_NONE;

	__u64 cur_addr = 0;
	bpf_probe_read_kernel(&cur_addr, sizeof(cur_addr), &d);
	__u64 acc = ~0ULL;
	__u32 found = 0;
	__u32 done = 0;
	__u32 app_ok = 1;
	__u32 user_ok = 1;
	__u32 has_restrict = 0;

	for (__u64 i = 0; i < LEGACY_MAX_DEPTH; i++) {
		struct dentry *cur = (struct dentry *)cur_addr;
		struct inode *inode = BPF_CORE_READ(cur, d_inode);
		if (inode) {
			struct inode_key key = {};
			key.dev = BPF_CORE_READ(inode, i_sb, s_dev);
			key.ino = BPF_CORE_READ(inode, i_ino);
			__u64 *mask = bpf_map_lookup_elem(&protected_inodes, &key);
			if (mask) {
				acc &= *mask;
				found = 1;
				if (bpf_map_lookup_elem(&app_restricted_inodes, &key)) {
					has_restrict = 1;
					if (app_ok && !caller_exe_allowed(key))
						app_ok = 0;
				}
				if (bpf_map_lookup_elem(&user_restricted_inodes, &key)) {
					has_restrict = 1;
					if (user_ok && !caller_uid_allowed(key))
						user_ok = 0;
				}
			}
		}

		__u64 parent = (__u64)BPF_CORE_READ(cur, d_parent);
		if (!parent || parent == cur_addr) {
			done = 1;
			break;
		}
		cur_addr = parent;
	}
	if (!done)
		return WALK_TOO_DEEP;

	/* A file opened by handle (open_by_handle_at) can come with a dentry
	 * that has no parents yet. Its folders are unknown, so it might sit in
	 * a protected one: refuse rather than guess. */
	__u32 disconnected = DCACHE_DISCONNECTED_OLD;
	if (bpf_core_enum_value_exists(enum dentry_flags, DCACHE_DISCONNECTED))
		disconnected = bpf_core_enum_value(enum dentry_flags, DCACHE_DISCONNECTED);
	struct dentry *top = (struct dentry *)cur_addr;
	if (BPF_CORE_READ(top, d_flags) & disconnected)
		return WALK_DISCONNECTED;

	*mask_out = acc;
	*app_ok_out = app_ok;
	*user_ok_out = user_ok;
	*has_restrict_out = has_restrict;
	return found ? WALK_FOUND : WALK_NONE;
}

#else

struct walk_state {
	__u64 cur;          /* address of the dentry to look at next */
	__u64 acc;          /* AND of the masks found so far */
	__u32 found;        /* a protected inode was on the path */
	__u32 done;         /* reached the filesystem root */
	__u32 app_ok;       /* 1 if every app-restricted inode on path allows caller */
	__u32 user_ok;      /* 1 if every user-restricted inode on path allows caller */
	__u32 has_restrict; /* 1 if any inode on path has app/user restrictions */
};

/* One step of the walk, run by bpf_loop. The verifier checks this body once
 * instead of once per level, which keeps every program far below its
 * instruction limit however deep MAX_DEPTH is. */
static long walk_step(__u64 index, void *data)
{
	struct walk_state *w = data;
	struct dentry *cur = (struct dentry *)w->cur;

	struct inode *inode = BPF_CORE_READ(cur, d_inode);
	if (inode) {
		struct inode_key key = {};
		key.dev = BPF_CORE_READ(inode, i_sb, s_dev);
		key.ino = BPF_CORE_READ(inode, i_ino);
		__u64 *mask = bpf_map_lookup_elem(&protected_inodes, &key);
		if (mask) {
			w->acc &= *mask;
			w->found = 1;
			if (bpf_map_lookup_elem(&app_restricted_inodes, &key)) {
				w->has_restrict = 1;
				if (w->app_ok && !caller_exe_allowed(key))
					w->app_ok = 0;
			}
			if (bpf_map_lookup_elem(&user_restricted_inodes, &key)) {
				w->has_restrict = 1;
				if (w->user_ok && !caller_uid_allowed(key))
					w->user_ok = 0;
			}
		}
	}

	__u64 parent = (__u64)BPF_CORE_READ(cur, d_parent);
	if (!parent || parent == w->cur) {
		w->done = 1;
		return 1; /* stop */
	}
	w->cur = parent;
	return 0;
}

/* Walks from d (which may be a negative dentry for a name being created) up
 * to its filesystem root, ANDing the masks of the protected inodes on the way. */
static __always_inline int walk(struct dentry *d, __u64 *mask_out,
				__u32 *app_ok_out, __u32 *user_ok_out,
				__u32 *has_restrict_out)
{
	__u64 dev = BPF_CORE_READ(d, d_sb, s_dev);
	if (!bpf_map_lookup_elem(&protected_devs, &dev))
		return WALK_NONE;

	struct walk_state w = {};
	/* Start from a plain address: walk_step only reads through it with
	 * bpf_probe_read_kernel, as it does for every parent after the first. */
	bpf_probe_read_kernel(&w.cur, sizeof(w.cur), &d);
	w.acc = ~0ULL;
	w.app_ok = 1;
	w.user_ok = 1;

	bpf_loop(MAX_DEPTH, walk_step, &w, 0);
	if (!w.done)
		return WALK_TOO_DEEP;

	/* A file opened by handle (open_by_handle_at) can come with a dentry
	 * that has no parents yet. Its folders are unknown, so it might sit in
	 * a protected one: refuse rather than guess. */
	__u32 disconnected = DCACHE_DISCONNECTED_OLD;
	if (bpf_core_enum_value_exists(enum dentry_flags, DCACHE_DISCONNECTED))
		disconnected = bpf_core_enum_value(enum dentry_flags, DCACHE_DISCONNECTED);
	struct dentry *top = (struct dentry *)w.cur;
	if (BPF_CORE_READ(top, d_flags) & disconnected)
		return WALK_DISCONNECTED;

	*mask_out = w.acc;
	*app_ok_out = w.app_ok;
	*user_ok_out = w.user_ok;
	*has_restrict_out = w.has_restrict;
	return w.found ? WALK_FOUND : WALK_NONE;
}

#endif

/* Returns 0 to allow or -EPERM to deny, and reports what the walk found. A
 * caller is allowed if every protected inode on the path includes its vault
 * user, or if all of them allow everyone the access in need (ALLOW_READ,
 * ALLOW_WRITE, ALLOW_CREATE, ALLOW_DELETE bits; 0 for owner-only changes
 * such as chmod/chown or hard-linking a protected file elsewhere). */
static __always_inline int check_ex_log(struct dentry *d, __u8 action, __u64 need,
					int *walk_out, __u64 *mask_out,
					__u32 *restrict_out, bool emit_allowed)
{
	*walk_out = WALK_NONE;
	*mask_out = 0;
	if (restrict_out)
		*restrict_out = 0;

	/* Walk first: on a filesystem without protected inodes (most of them,
	 * and most file operations) it ends after one lookup, and nothing else
	 * needs looking up. */
	__u64 mask = 0;
	__u32 app_ok = 1;
	__u32 user_ok = 1;
	__u32 has_restrict = 0;
	int w = walk(d, &mask, &app_ok, &user_ok, &has_restrict);
	*walk_out = w;
	*mask_out = mask;
	if (restrict_out)
		*restrict_out = has_restrict;
	if (w == WALK_NONE)
		return 0;

	__u32 tgid = current_tgid();
	if (is_daemon(tgid))
		return 0;

	__u32 su = session_of(tgid);
	__u64 bit = 0;
	if (su < MAX_VAULT_USERS)
		bit = 1ULL << su;
	__u64 ubit = uid_unlock_mask();

	if (w == WALK_FOUND) {
		if (mask & (bit | ubit)) {
			if (emit_allowed && log_all_access)
				emit_dentry(d, su, action, REASON_ALLOWED);
			return 0;
		}
		if (need && (mask & need) == need && app_ok && user_ok) {
			/* fsprotect's own files (its program, unit and
			 * socket) have no vault user in their mask. Using
			 * them is routine, so only vaults are reported. */
			if (emit_allowed && log_all_access && (mask & ((1ULL << MAX_VAULT_USERS) - 1)))
				emit_dentry(d, su, action, REASON_ALLOWED);
			return 0;
		}
	}

	__u8 reason = REASON_NOT_AUTHORIZED;
	if (w == WALK_TOO_DEEP)
		reason = REASON_TOO_DEEP;
	else if (w == WALK_DISCONNECTED)
		reason = REASON_DISCONNECTED;
	emit_dentry(d, su, action, reason);
	return -EPERM;
}

static __always_inline int check_ex(struct dentry *d, __u8 action, __u64 need,
				    int *walk_out, __u64 *mask_out)
{
	return check_ex_log(d, action, need, walk_out, mask_out, NULL, true);
}

/* Records key with mask ANDed into any mask it already has. Fails (and the
 * caller refuses the operation) if the map is full, so a new name of a
 * protected file never goes unrecorded. */
static __always_inline int protect_inode(struct inode *inode, __u64 mask)
{
	struct inode_key key = {};
	key.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	key.ino = BPF_CORE_READ(inode, i_ino);
	__u64 *old = bpf_map_lookup_elem(&protected_inodes, &key);
	if (old)
		mask &= *old;
	return bpf_map_update_elem(&protected_inodes, &key, &mask, BPF_ANY);
}

static __always_inline int check_need(struct dentry *d, __u8 action, __u64 need)
{
	int w;
	__u64 mask;
	return check_ex(d, action, need, &w, &mask);
}

/* For changes only the owner's session may make. */
static __always_inline int check(struct dentry *d, __u8 action)
{
	return check_need(d, action, 0);
}

/* One context read at a fixed offset. It is asm so the compiler can't merge
 * the reads in hook_arg into a single read at a computed offset, which the
 * verifier refuses. */
#define CTX_LOAD(ctx, n) ({						\
	__u64 __v;							\
	asm volatile("%[v] = *(u64 *)(%[c] + %[off])"			\
		     : [v] "=r"(__v)					\
		     : [c] "r"(ctx), [off] "i"((n) * 8));		\
	__v;								\
})

static __always_inline __u64 hook_arg(unsigned long long *ctx, __u32 pos)
{
	if (pos == 0)
		return CTX_LOAD(ctx, 0);
	if (pos == 1)
		return CTX_LOAD(ctx, 1);
	if (pos == 2)
		return CTX_LOAD(ctx, 2);
	if (pos == 3)
		return CTX_LOAD(ctx, 3);
	if (pos == 4)
		return CTX_LOAD(ctx, 4);
	if (pos == 5)
		return CTX_LOAD(ctx, 5);
	if (pos == 6)
		return CTX_LOAD(ctx, 6);
	if (pos == 7)
		return CTX_LOAD(ctx, 7);
	return 0;
}

/* The argument behind arg_<name>, in a program whose context is ctx. */
#define ARG(name) hook_arg(ctx, arg_##name)

SEC("lsm/file_open")
int guard_file_open(unsigned long long *ctx)
{
	struct file *file = (struct file *)ARG(file_open_file);
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	if (inode && (BPF_CORE_READ(inode, i_mode) & S_IFMT) == S_IFBLK) {
		__u32 rdev = BPF_CORE_READ(inode, i_rdev);
		__u32 tgid = current_tgid();
		if (bpf_map_lookup_elem(&raw_devices, &rdev) && !is_daemon(tgid)) {
			emit(ACT_RAW_DISK, REASON_TAMPER, session_of(tgid), rdev,
			     BPF_CORE_READ(file, f_path.dentry, d_name.name));
			return -EPERM;
		}
	}
	/* Reading (including listing a folder or running a program) and writing
	 * are checked here; create, delete and rename are checked in their own
	 * inode hooks. */
	__u32 fmode = BPF_CORE_READ(file, f_mode);
	__u64 need = 0;
	if (fmode & FMODE_READ)
		need |= ALLOW_READ;
	if (fmode & FMODE_WRITE)
		need |= ALLOW_WRITE;
	struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
	int ret = check_need(d, ACT_OPEN, need);
	if (ret || !inode || BPF_CORE_READ(d, d_inode) == inode)
		return ret;

	/* overlayfs before 6.8 opens the real file under the overlay's path, so
	 * the walk above saw only the overlay. Check where the real file is. */
	__u64 first = (__u64)BPF_CORE_READ(inode, i_dentry.first);
	if (!first)
		return 0;
	struct dentry *alias = (struct dentry *)(first - bpf_core_field_offset(struct dentry, d_u.d_alias));
	return check_need(alias, ACT_OPEN, need);
}

static __always_inline __u8 dir_flags(struct inode *inode)
{
	if (!inode)
		return 0;
	struct inode_key key = {};
	key.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	key.ino = BPF_CORE_READ(inode, i_ino);
	__u8 *f = bpf_map_lookup_elem(&guarded_dirs, &key);
	return f ? *f : 0;
}

static __always_inline int deny_service(struct dentry *d)
{
	__u32 me = current_tgid();
	if (is_daemon(me))
		return 0;
	emit_dentry(d, session_of(me), ACT_SERVICE, REASON_TAMPER);
	return -EPERM;
}

/* Refuses to rename or remove a folder the boot service depends on. */
static __always_inline int guard_dir(struct dentry *d)
{
	return dir_flags(BPF_CORE_READ(d, d_inode)) ? deny_service(d) : 0;
}

/* Refuses a new fsprotect.service or fsprotect.service.d in a systemd unit
 * folder: that is how "systemctl mask" and "systemctl edit" work. */
static __always_inline int guard_new_unit(struct dentry *d)
{
	if (!(dir_flags(BPF_CORE_READ(d, d_parent, d_inode)) & DIR_UNITS))
		return 0;

	static const char unit[] = "fsprotect.service"; /* 17 characters */
	char name[24] = {};
	long len = bpf_probe_read_kernel_str(name, sizeof(name), BPF_CORE_READ(d, d_name.name));
	if (len != 18 && !(len == 20 && name[17] == '.' && name[18] == 'd'))
		return 0;
	for (int i = 0; i < 17; i++)
		if (name[i] != unit[i])
			return 0;
	return deny_service(d);
}

SEC("lsm/inode_unlink")
int guard_unlink(unsigned long long *ctx)
{
	return check_need((struct dentry *)ARG(inode_unlink_dentry), ACT_UNLINK, ALLOW_DELETE);
}

SEC("lsm/inode_rmdir")
int guard_rmdir(unsigned long long *ctx)
{
	int ret = guard_dir((struct dentry *)ARG(inode_rmdir_dentry));
	if (ret)
		return ret;
	return check_need((struct dentry *)ARG(inode_rmdir_dentry), ACT_RMDIR, ALLOW_DELETE);
}

SEC("lsm/inode_rename")
int guard_rename(unsigned long long *ctx)
{
	struct dentry *old_dentry = (struct dentry *)ARG(inode_rename_old_dentry);
	struct dentry *new_dentry = (struct dentry *)ARG(inode_rename_new_dentry);
	int w1, w2;
	__u64 m1, m2;
	__u32 r1 = 0, r2 = 0;

	struct inode *new_inode = BPF_CORE_READ(new_dentry, d_inode);
	__u64 new_need = new_inode ? (ALLOW_CREATE | ALLOW_DELETE) : ALLOW_CREATE;

	int ret = guard_dir(old_dentry);
	if (ret)
		return ret;
	ret = guard_dir(new_dentry);
	if (ret)
		return ret;
	ret = guard_new_unit(new_dentry);
	if (ret)
		return ret;
	/* Only emit [ALLOWED] once on the final check so a single rename
	 * doesn't produce 2-3 duplicate audit lines. */
	ret = check_ex_log(old_dentry, ACT_RENAME, ALLOW_DELETE, &w1, &m1, &r1, false);
	if (ret)
		return ret;
	ret = check_ex_log(new_dentry, ACT_RENAME, new_need, &w2, &m2, &r2, false);
	if (ret)
		return ret;

	/* Moving a protected entry out of its vault, into another vault, or
	 * across directories with app/user restrictions must not let an outsider
	 * with only -allow delete/create bypass restrictions via mv. Require an
	 * authorized session/uid unlock for the source. */
	struct dentry *p1 = BPF_CORE_READ(old_dentry, d_parent);
	struct dentry *p2 = BPF_CORE_READ(new_dentry, d_parent);
	if (w1 == WALK_FOUND && (w2 != WALK_FOUND || m1 != m2 || ((r1 || r2) && p1 != p2))) {
		ret = check_ex_log(old_dentry, ACT_RENAME, 0, &w1, &m1, &r1, false);
		if (ret)
			return ret;
	}

	/* Moving something into a protected folder. A file may have other names
	 * (hard links made before), which must not stay open: record its inode.
	 * A folder's contents can't be walked here, so the daemon rescans. */
	struct inode *moved = BPF_CORE_READ(old_dentry, d_inode);
	if (w2 == WALK_FOUND && moved && (w1 != WALK_FOUND || m1 != m2)) {
		if ((BPF_CORE_READ(moved, i_mode) & S_IFMT) == S_IFDIR) {
			emit_dentry(old_dentry, session_of(current_tgid()), ACT_MOVED_IN, 0);
		} else if (BPF_CORE_READ(moved, __i_nlink) > 1 &&
			   protect_inode(moved, m2 & (w1 == WALK_FOUND ? m1 : ~0ULL))) {
			emit_dentry(old_dentry, session_of(current_tgid()), ACT_RENAME, REASON_MAP_FULL);
			return -EPERM;
		}
	}

	/* If a directly-protected inode (a protected file/folder or hard-linked
	 * file) is replaced by rename (such as vim or sed -i atomic save), carry
	 * its protection mask over to the replacement inode. Also fail closed
	 * for app/user restrictions on the replacement inode and request a
	 * rescan so the daemon syncs the allowlists onto the new inode. */
	struct inode *old_inode = BPF_CORE_READ(old_dentry, d_inode);
	if (new_inode && old_inode) {
		struct inode_key nkey = {};
		nkey.dev = BPF_CORE_READ(new_inode, i_sb, s_dev);
		nkey.ino = BPF_CORE_READ(new_inode, i_ino);
		__u64 *nmask = bpf_map_lookup_elem(&protected_inodes, &nkey);
		if (nmask) {
			if (protect_inode(old_inode, *nmask)) {
				emit_dentry(old_dentry, session_of(current_tgid()), ACT_RENAME, REASON_MAP_FULL);
				return -EPERM;
			}
			__u8 one = 1;
			struct inode_key okey = {};
			okey.dev = BPF_CORE_READ(old_inode, i_sb, s_dev);
			okey.ino = BPF_CORE_READ(old_inode, i_ino);
			bool restricted = false;
			if (bpf_map_lookup_elem(&app_restricted_inodes, &nkey)) {
				bpf_map_update_elem(&app_restricted_inodes, &okey, &one, BPF_ANY);
				restricted = true;
			}
			if (bpf_map_lookup_elem(&user_restricted_inodes, &nkey)) {
				bpf_map_update_elem(&user_restricted_inodes, &okey, &one, BPF_ANY);
				restricted = true;
			}
			if (restricted)
				emit_dentry(new_dentry, session_of(current_tgid()), ACT_MOVED_IN, 0);
		}
	}

	if (log_all_access && (w1 == WALK_FOUND || w2 == WALK_FOUND)) {
		__u32 tgid = current_tgid();
		if (!is_daemon(tgid)) {
			__u64 eff = w1 == WALK_FOUND ? m1 : m2;
			if (w1 == WALK_FOUND && w2 == WALK_FOUND)
				eff = m1 & m2;
			if (eff & ((1ULL << MAX_VAULT_USERS) - 1))
				emit_dentry(new_dentry, session_of(tgid), ACT_RENAME, REASON_ALLOWED);
		}
	}
	return 0;
}

SEC("lsm/inode_setattr")
int guard_setattr(unsigned long long *ctx)
{
	struct dentry *dentry = (struct dentry *)ARG(inode_setattr_dentry);
	struct iattr *attr = (struct iattr *)ARG(inode_setattr_attr);

	/* Size and times change with writing (truncate, O_TRUNC, touch); mode
	 * and owner changes (chmod, chown) are the owner's session's alone. */
	unsigned int valid = BPF_CORE_READ(attr, ia_valid);
	__u64 need = (valid & (ATTR_MODE | ATTR_UID | ATTR_GID)) ? 0 : ALLOW_WRITE;
	return check_need(dentry, ACT_SETATTR, need);
}

SEC("lsm/inode_create")
int guard_create(unsigned long long *ctx)
{
	struct dentry *d = (struct dentry *)ARG(inode_create_dentry);
	int ret = guard_new_unit(d);
	return ret ? ret : check_need(d, ACT_CREATE, ALLOW_CREATE);
}

SEC("lsm/inode_mkdir")
int guard_mkdir(unsigned long long *ctx)
{
	struct dentry *d = (struct dentry *)ARG(inode_mkdir_dentry);
	int ret = guard_new_unit(d);
	return ret ? ret : check_need(d, ACT_MKDIR, ALLOW_CREATE);
}

/* Besides the access check, a new hard link touching a protected folder puts
 * the file's own inode in protected_inodes, so the file stays protected under
 * every name it has, including names outside the folder. */
SEC("lsm/inode_link")
int guard_link(unsigned long long *ctx)
{
	struct dentry *old_dentry = (struct dentry *)ARG(inode_link_old_dentry);
	struct dentry *new_dentry = (struct dentry *)ARG(inode_link_new_dentry);
	int w1, w2;
	__u64 m1, m2;

	int ret = guard_new_unit(new_dentry);
	if (ret)
		return ret;
	ret = check_ex(old_dentry, ACT_LINK, 0, &w1, &m1);
	if (ret)
		return ret;
	ret = check_ex(new_dentry, ACT_LINK, ALLOW_CREATE, &w2, &m2);
	if (ret)
		return ret;
	if (w1 != WALK_FOUND && w2 != WALK_FOUND)
		return 0;

	struct inode *inode = BPF_CORE_READ(old_dentry, d_inode);
	if (!inode)
		return 0;

	__u64 mask = (w1 == WALK_FOUND ? m1 : ~0ULL) & (w2 == WALK_FOUND ? m2 : ~0ULL);
	if (protect_inode(inode, mask)) {
		emit_dentry(old_dentry, session_of(current_tgid()), ACT_LINK, REASON_MAP_FULL);
		return -EPERM;
	}
	return 0;
}

/* Forget an inode once it has been deleted and freed. Its number will be
 * reused, and a stale entry would then lock an unrelated new file (an
 * atomic save in /etc could make resolv.conf unreadable for everyone).
 * Inodes merely dropped from the cache are still linked and keep theirs. */
SEC("lsm/inode_free_security")
int forget_inode(unsigned long long *ctx)
{
	struct inode *inode = (struct inode *)ARG(inode_free_security_inode);

	if (BPF_CORE_READ(inode, __i_nlink) != 0)
		return 0;
	/* Only where no two live inodes share a number. On btrfs every
	 * subvolume numbers its inodes from 256: anyone could free an inode of
	 * their own with a protected inode's number and wipe its entry. A stale
	 * entry elsewhere only over-protects a later file with that number. */
	unsigned long magic = BPF_CORE_READ(inode, i_sb, s_magic);
	if (magic != EXT4_SUPER_MAGIC && magic != XFS_SUPER_MAGIC && magic != F2FS_SUPER_MAGIC)
		return 0;

	struct inode_key key = {};
	key.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	key.ino = BPF_CORE_READ(inode, i_ino);
	if (bpf_map_lookup_elem(&protected_inodes, &key))
		bpf_map_delete_elem(&protected_inodes, &key);
	return 0;
}

SEC("lsm/inode_symlink")
int guard_symlink(unsigned long long *ctx)
{
	struct dentry *d = (struct dentry *)ARG(inode_symlink_dentry);
	int ret = guard_new_unit(d);
	return ret ? ret : check_need(d, ACT_SYMLINK, ALLOW_CREATE);
}

SEC("lsm/inode_mknod")
int guard_mknod(unsigned long long *ctx)
{
	struct dentry *d = (struct dentry *)ARG(inode_mknod_dentry);
	int ret = guard_new_unit(d);
	return ret ? ret : check_need(d, ACT_MKNOD, ALLOW_CREATE);
}

/* Nobody but the daemon may signal the daemon. Signals the kernel sends on
 * its own (terminal keys, OOM killer) don't pass through this hook. */
SEC("lsm/task_kill")
int guard_kill(unsigned long long *ctx)
{
	struct task_struct *p = (struct task_struct *)ARG(task_kill_p);
	int sig = (int)ARG(task_kill_sig);

	if (sig == 0)
		return 0;

	__u32 target = BPF_CORE_READ(p, tgid);
	__u32 me = current_tgid();
	if (me == target)
		return 0;

	if (is_daemon(target)) {
		emit(ACT_KILL, REASON_TAMPER, session_of(me), target, NULL);
		return -EPERM;
	}

	/* A signal that dumps core writes the process's memory, which may hold
	 * protected data, to a file outside the vault. Only the process's own
	 * session may send one to a logged-in process. Other signals (TERM,
	 * KILL, HUP...) stay allowed, so shutdown and job control work. */
	if (sig < 0 || sig > 31 || !(CORE_SIGNALS & (1U << sig)))
		return 0;
	__u32 ts = session_of(target);
	__u32 mine = session_of(me);
	if (ts == NO_SESSION || mine == ts || is_daemon(me))
		return 0;
	emit(ACT_SESSION_SIGNAL, REASON_TAMPER, mine, ((__u64)sig << 32) | target, NULL);
	return -EPERM;
}

/* Resource limits of the daemon and of logged-in processes are theirs: from
 * outside, a raised core limit (with a core-dumping signal the kernel sends
 * itself, like SIGXCPU after a lowered CPU limit) would dump a session's
 * memory, and the daemon's limits could make it fail. */
SEC("lsm/task_setrlimit")
int guard_setrlimit(unsigned long long *ctx)
{
	struct task_struct *p = (struct task_struct *)ARG(task_setrlimit_p);
	__u32 target = BPF_CORE_READ(p, tgid);
	__u32 me = current_tgid();
	if (me == target || is_daemon(me))
		return 0;

	__u32 mine = session_of(me);
	if (!is_daemon(target)) {
		__u32 ts = session_of(target);
		if (ts == NO_SESSION || mine == ts)
			return 0;
	}
	emit(ACT_RLIMIT, REASON_TAMPER, mine, target, NULL);
	return -EPERM;
}

/* ptrace and everything gated like it (/proc/<pid>/mem, fd, environ,
 * process_vm_readv, pidfd_getfd): nobody may inspect the daemon, and only a
 * process of the same vault session may inspect a logged-in process, which
 * may hold protected files open or their contents in memory. */
SEC("lsm/ptrace_access_check")
int guard_ptrace(unsigned long long *ctx)
{
	struct task_struct *child = (struct task_struct *)ARG(ptrace_access_check_child);
	unsigned int mode = (unsigned int)ARG(ptrace_access_check_mode);

	__u32 target = BPF_CORE_READ(child, tgid);
	__u32 me = current_tgid();
	if (me == target || is_daemon(me))
		return 0;

	bool deny = false;
	if (is_daemon(target)) {
		deny = true;
	} else {
		__u32 target_session = session_of(target);
		if (target_session != NO_SESSION && session_of(me) != target_session)
			deny = true;
	}
	if (!deny)
		return 0;

	if (!(mode & PTRACE_MODE_NOAUDIT))
		emit(ACT_PTRACE, REASON_TAMPER, session_of(me), target, NULL);
	return -EPERM;
}

/* Nobody but the daemon may turn the id of one of its programs, maps or
 * links into a file descriptor. */
SEC("lsm/bpf")
int guard_bpf(unsigned long long *ctx)
{
	int cmd = (int)ARG(bpf_cmd);
	union bpf_attr *attr = (union bpf_attr *)ARG(bpf_attr);

	/* A program on security_bpf (fmod_ret) or on the BPF LSM's bpf hook can
	 * make this hook return early, after which ids give out descriptors of
	 * the daemon's links and maps. Nobody but the daemon may load one. Ids
	 * are compared whatever BTF object they name: no other BTF has as many
	 * types, so a match can't be a different target. */
	if (cmd == BPF_PROG_LOAD) {
		__u32 target = BPF_CORE_READ(attr, attach_btf_id);
		if (!target || (target != btf_id_security_bpf && target != btf_id_bpf_lsm_bpf))
			return 0;
		__u32 me = current_tgid();
		if (is_daemon(me))
			return 0;
		emit(ACT_BPF_LOAD, REASON_TAMPER, session_of(me), target, NULL);
		return -EPERM;
	}

	__u32 kind;
	switch (cmd) {
	case BPF_PROG_GET_FD_BY_ID:
		kind = OBJ_PROG;
		break;
	case BPF_MAP_GET_FD_BY_ID:
		kind = OBJ_MAP;
		break;
	case BPF_LINK_GET_FD_BY_ID:
		kind = OBJ_LINK;
		break;
	default:
		return 0;
	}

	__u32 me = current_tgid();
	if (is_daemon(me))
		return 0;

	struct obj_key key = {};
	key.kind = kind;
	/* prog_id, map_id and link_id share the first word of the attr union. */
	if (bpf_probe_read_kernel(&key.id, sizeof(key.id), attr))
		return 0;
	if (!bpf_map_lookup_elem(&guarded_objects, &key))
		return 0;

	emit(ACT_BPF, REASON_TAMPER, session_of(me), ((__u64)kind << 32) | key.id, NULL);
	return -EPERM;
}

/* Path lookups inside the pin folder are refused, so the pinned links can't
 * be opened with BPF_OBJ_GET (which would allow detaching them). */
SEC("lsm/inode_permission")
int guard_permission(unsigned long long *ctx)
{
	struct inode *inode = (struct inode *)ARG(inode_permission_inode);
	int mask = (int)ARG(inode_permission_mask);

	if (BPF_CORE_READ(inode, i_ino) != pin_ino)
		return 0;
	if (BPF_CORE_READ(inode, i_sb, s_dev) != pin_dev)
		return 0;

	__u32 me = current_tgid();
	if (is_daemon(me))
		return 0;

	if (!(mask & MAY_NOT_BLOCK))
		emit(ACT_PIN_LOOKUP, REASON_TAMPER, session_of(me), pin_ino, NULL);
	return -EPERM;
}

/* Unmounting the bpffs that holds the pins (or a mount above it, lazily)
 * would drop the pins, so those mounts stay. */
SEC("lsm/sb_umount")
int guard_umount(unsigned long long *ctx)
{
	struct vfsmount *mnt = (struct vfsmount *)ARG(sb_umount_mnt);

	/* container_of(mnt, struct mount, mnt), with a CO-RE offset. Done on a
	 * plain address, since the verifier tracks mnt as a typed pointer. */
	__u64 addr = 0;
	bpf_probe_read_kernel(&addr, sizeof(addr), &mnt);
	struct mount *m = (struct mount *)(addr - bpf_core_field_offset(struct mount, mnt));
	__u32 id = BPF_CORE_READ(m, mnt_id);
	if (!bpf_map_lookup_elem(&guarded_mounts, &id)) {
		struct inode *mp = BPF_CORE_READ(m, mnt_mountpoint, d_inode);
		if (!mp)
			return 0;
		struct inode_key key = {};
		key.dev = BPF_CORE_READ(mp, i_sb, s_dev);
		key.ino = BPF_CORE_READ(mp, i_ino);
		if (!bpf_map_lookup_elem(&guarded_mountpoints, &key))
			return 0;
		/* Private or slave copies in another mount namespace cannot
		 * propagate an unmount back to the host's guarded mounts.
		 * Allowing them keeps snap-confine (Firefox, VS Code, Multipass),
		 * systemd sandboxing and containers working. */
		if (host_mnt_ns_inum) {
			__u32 ns_inum = BPF_CORE_READ(m, mnt_ns, ns.inum);
			int mnt_flags = BPF_CORE_READ(m, mnt.mnt_flags);
			if (ns_inum && ns_inum != host_mnt_ns_inum && !(mnt_flags & MNT_SHARED))
				return 0;
		}
	}

	__u32 me = current_tgid();
	if (is_daemon(me))
		return 0;

	emit(ACT_UNMOUNT, REASON_TAMPER, session_of(me), id,
	     BPF_CORE_READ(mnt, mnt_root, d_name.name));
	return -EPERM;
}

/* A mount on or inside a protected folder would hide its contents, or catch
 * what its owner writes there later (an overlay or tmpfs on top). Only the
 * owner's session may mount there. */
SEC("lsm/sb_mount")
int guard_mount(unsigned long long *ctx)
{
	struct path *path = (struct path *)ARG(sb_mount_path);
	return check(BPF_CORE_READ(path, dentry), ACT_MOUNT);
}

SEC("lsm/move_mount")
int guard_move_mount(unsigned long long *ctx)
{
	struct path *to = (struct path *)ARG(move_mount_to_path);
	return check(BPF_CORE_READ(to, dentry), ACT_MOUNT);
}

/* A unix socket inside a protected folder reaches whatever serves it, often
 * a program of the owner's session (an ssh control master, an editor
 * server). Connecting or sending to one is writing to it, as for the Linux
 * permissions: the owner's session, or a path that allows write. */
static __always_inline int check_unix_peer(struct sock *other)
{
	if (!other)
		return 0;
	struct dentry *d = BPF_CORE_READ((struct unix_sock *)other, path.dentry);
	if (!d)
		return 0; /* abstract or unbound */
	return check_need(d, ACT_CONNECT, ALLOW_WRITE);
}

SEC("lsm/unix_stream_connect")
int guard_unix_connect(unsigned long long *ctx)
{
	return check_unix_peer((struct sock *)ARG(unix_stream_connect_other));
}

SEC("lsm/unix_may_send")
int guard_unix_send(unsigned long long *ctx)
{
	struct socket *other = (struct socket *)ARG(unix_may_send_other);
	return check_unix_peer(BPF_CORE_READ(other, sk));
}

/* A new process inherits its parent's session. Runs before the child is
 * first scheduled, so it never runs unauthenticated. Threads share the tgid
 * entry already. */
SEC("tp_btf/sched_process_fork")
int on_fork(unsigned long long *ctx)
{
	struct task_struct *parent = (struct task_struct *)ARG(sched_process_fork_parent);
	struct task_struct *child = (struct task_struct *)ARG(sched_process_fork_child);

	__u32 ptgid = BPF_CORE_READ(parent, tgid);
	__u32 ctgid = BPF_CORE_READ(child, tgid);
	if (ptgid == ctgid)
		return 0;

	__u32 *user = bpf_map_lookup_elem(&sessions, &ptgid);
	if (!user)
		return 0;

	__u32 u = *user;
	bpf_map_update_elem(&sessions, &ctgid, &u, BPF_ANY);
	return 0;
}

/* Drop the process's session (and daemon rights) when its last thread exits,
 * before the PID can be reused. Threads killed by another thread's execve
 * don't end the group, so an exec'd shell keeps its session.
 *
 * signal->live counts the group's threads still running, and every kernel
 * takes the exiting thread off it before this tracepoint, so 0 means the
 * group is gone. (Kernels from 6.16 also pass that as a group_dead argument;
 * the counter works on all of them.) */
SEC("tp_btf/sched_process_exit")
int on_exit(unsigned long long *ctx)
{
	struct task_struct *p = (struct task_struct *)ARG(sched_process_exit_p);

	struct signal_struct *sig = BPF_CORE_READ(p, signal);
	if (!sig || BPF_CORE_READ(sig, live.counter) != 0)
		return 0;

	__u32 tgid = BPF_CORE_READ(p, tgid);
	bpf_map_delete_elem(&sessions, &tgid);
	bpf_map_delete_elem(&allowed_pids, &tgid);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
