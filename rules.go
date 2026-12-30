package main

import (
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/cilium/ebpf"
)

// keySet is a set of protected inodes.
type keySet map[ProtectorInodeKey]struct{}

// rootRef names one protected root: a user's folder or file, or (user ==
// ownRoot) one of fsprotect's own paths, which no session may touch.
type rootRef struct {
	user uint32
	path string
}

const ownRoot = ^uint32(0)

// rootScan is what a configured root protects now: its mask (the owner's
// bit and the access it allows everyone else) and the inodes it resolves to.
type rootScan struct {
	mask uint64
	keys []ProtectorInodeKey
}

// rootState is what a root has protected so far, and with which mask.
type rootState struct {
	mask uint64
	keys keySet
}

// rootMasks lists the roots db asks for, with their masks.
func rootMasks(db *DB) map[rootRef]uint64 {
	out := map[rootRef]uint64{}
	for _, u := range db.Users {
		for _, p := range u.Paths {
			out[rootRef{u.ID, p}] = u.maskOf(p)
		}
	}
	return out
}

// releasedRoots lists the roots of cur whose inodes next may protect less:
// the roots next drops, and those whose access next changes.
func releasedRoots(cur, next *DB) map[rootRef]bool {
	keep := rootMasks(next)
	out := map[rootRef]bool{}
	for r, m := range rootMasks(cur) {
		if km, ok := keep[r]; !ok || km != m {
			out[r] = true
		}
	}
	return out
}

// rulePlan is how protected_inodes changes to match a new rule set.
type rulePlan struct {
	puts    map[ProtectorInodeKey]uint64
	dels    []ProtectorInodeKey
	derived map[rootRef]rootState // what each root protects afterwards
}

// planRules works out the map changes for a new rule set.
//
//   - scanned: each configured root's mask and the inodes it resolves to now
//     (the root, plus hard-linked files and nested mount roots under a
//     folder). A root whose path is gone is still listed, with no inodes.
//   - derived: every inode each root has protected so far.
//   - live: protected_inodes as it is now.
//   - released: roots their owner removed or changed the access of (which
//     takes their password). Only those roots' inodes may lose protection.
//   - dropped: bits of users deleted (with their password). Every entry with
//     such a bit goes, including ones the hooks recorded that no root lists,
//     so nothing stays tied to an id a later user may get.
//
// Otherwise protection never shrinks. A root whose path now leads elsewhere
// (because a folder above it was renamed, or a mount hides it) keeps every
// inode it has protected, so root can't lift protection by moving a parent
// folder and running reload. Masks are only ever narrowed, so naming another
// user's inode in a new root locks it for both users rather than opening it.
// Entries the hooks added (new hard links, renamed-over files) stay as well.
// Inodes leave the map when their owner removes the root, or when the kernel
// forgets them because they were deleted.
func planRules(scanned map[rootRef]rootScan, derived map[rootRef]rootState,
	live map[ProtectorInodeKey]uint64, released map[rootRef]bool, dropped uint64) rulePlan {

	inLive := func(s keySet) keySet {
		out := keySet{}
		for k := range s {
			if _, ok := live[k]; ok { // gone: the kernel forgot a deleted inode
				out[k] = struct{}{}
			}
		}
		return out
	}

	next := map[rootRef]rootState{}
	for r, sc := range scanned {
		s := inLive(derived[r].keys)
		for _, k := range sc.keys {
			s[k] = struct{}{}
		}
		next[r] = rootState{mask: sc.mask, keys: s}
	}
	// A root that is neither configured nor released by its owner keeps what
	// it had.
	for r, st := range derived {
		if _, ok := next[r]; !ok && !released[r] {
			next[r] = rootState{mask: st.mask, keys: inLive(st.keys)}
		}
	}

	want := map[ProtectorInodeKey]uint64{}
	for _, st := range next {
		for k := range st.keys {
			if m, ok := want[k]; ok {
				want[k] = m & st.mask
			} else {
				want[k] = st.mask
			}
		}
	}

	// Inodes of released roots are recomputed from the roots as they are now,
	// which may widen or drop them. Every other mask can only narrow.
	free := keySet{}
	for r := range released {
		for k := range derived[r].keys {
			free[k] = struct{}{}
		}
	}
	if dropped != 0 {
		for k, m := range live {
			if m&dropped != 0 {
				free[k] = struct{}{}
			}
		}
	}

	plan := rulePlan{puts: map[ProtectorInodeKey]uint64{}, derived: next}
	for k, m := range want {
		old, ok := live[k]
		if ok {
			if _, f := free[k]; !f {
				m &= old
			}
			if m == old {
				continue
			}
		}
		plan.puts[k] = m
	}
	for k := range free {
		_, wanted := want[k]
		_, present := live[k]
		if !wanted && present {
			plan.dels = append(plan.dels, k)
		}
	}
	return plan
}

// applyRules makes the maps protect db: every user's folders and files (with
// the hard-linked files and nested mounts under them), fsprotect's own
// folders, and the raw block devices underneath. New entries go in before
// any are removed, so nothing is ever briefly exposed. released names the
// roots whose owner removed them or changed their access; nothing else loses
// protection.
// Caller holds d.changeMu.
func (d *daemon) applyRules(db *DB, released map[rootRef]bool, dropped uint64) error {
	mounts, err := readMounts()
	if err != nil {
		return err
	}
	scanned, err := d.scanRoots(db, mounts)
	if err != nil {
		return err
	}
	live, err := d.maps.inodes.Entries()
	if err != nil {
		return fmt.Errorf("reading protected inodes: %w", err)
	}
	if err := claimConflicts(scanned, d.derived, live); err != nil {
		return err
	}
	starting := d.derived == nil
	if err := d.guardBootDirs(mounts, starting); err != nil {
		return err
	}
	plan := planRules(scanned, d.derived, live, released, dropped)

	final := maps.Clone(live)
	maps.Copy(final, plan.puts)
	for _, k := range plan.dels {
		delete(final, k)
	}
	devs := map[uint64]uint8{}
	for k := range final {
		devs[k.Dev] = 1
	}

	// Devices first: the walk skips any filesystem not listed there.
	if err := putAll(d.maps.devs, devs); err != nil {
		return fmt.Errorf("updating protected filesystems: %w", err)
	}
	if err := putAll(d.maps.inodes, plan.puts); err != nil {
		return fmt.Errorf("updating protected inodes: %w", err)
	}
	for _, k := range plan.dels {
		if err := d.maps.inodes.Delete(k); err != nil {
			return fmt.Errorf("removing protected inode: %w", err)
		}
	}
	if err := syncMap(d.maps.devs, devs); err != nil {
		return fmt.Errorf("updating protected filesystems: %w", err)
	}
	d.derived = plan.derived
	if len(plan.dels) > 0 {
		log.Printf("released %d inode(s) of removed path(s)", len(plan.dels))
	}

	raw := map[uint32]uint8{}
	if !d.allowRawDisk {
		found, unknown := rawDevices(devs, mounts)
		var names []string
		for dev, name := range found {
			raw[dev] = 1
			names = append(names, name)
		}
		if len(names) > 0 {
			sort.Strings(names)
			log.Printf("blocking raw reads of %s", strings.Join(names, ", "))
		}
		if starting {
			for _, m := range unknown {
				log.Printf("warning: found no disk under %s (%s on %s); raw reads of it can't be blocked", m.MountPoint, m.FSType, m.Source)
			}
		}
	}
	if err := syncMap(d.maps.raw, raw); err != nil {
		return err
	}
	return d.syncAppRules(db, plan.derived, mounts)
}

func (d *daemon) syncAppRules(db *DB, derived map[rootRef]rootState, mounts mountTable) error {
	if d.maps.appRestricted == nil || d.maps.appRules == nil {
		return nil
	}
	wantRestricted := map[ProtectorInodeKey]uint8{}
	wantRules := map[ProtectorAppRuleKey]uint8{}
	for _, u := range db.Users {
		for _, p := range u.Paths {
			apps := u.Apps[p]
			if len(apps) == 0 {
				continue
			}
			var exeKeys []ProtectorInodeKey
			for _, exe := range apps {
				ek, err := inodeKeyFor(exe, mounts, true)
				if err != nil {
					log.Printf("warning: app %s for %s: %v (run 'fsprotect reload' after installing/upgrading it)", exe, p, err)
					continue
				}
				exeKeys = append(exeKeys, ek)
			}
			for target := range derived[rootRef{u.ID, p}].keys {
				wantRestricted[target] = 1
				for _, ek := range exeKeys {
					wantRules[ProtectorAppRuleKey{Target: target, Exe: ek}] = 1
				}
			}
		}
	}
	// Put rules before marking targets restricted; unmark targets before removing stale rules.
	if err := putAll(d.maps.appRules, wantRules); err != nil {
		return fmt.Errorf("updating app rules: %w", err)
	}
	if err := putAll(d.maps.appRestricted, wantRestricted); err != nil {
		return fmt.Errorf("updating app-restricted inodes: %w", err)
	}
	if err := syncMap(d.maps.appRestricted, wantRestricted); err != nil {
		return fmt.Errorf("syncing app-restricted inodes: %w", err)
	}
	if err := syncMap(d.maps.appRules, wantRules); err != nil {
		return fmt.Errorf("syncing app rules: %w", err)
	}
	return d.syncUserRules(db, derived)
}

func (d *daemon) syncUserRules(db *DB, derived map[rootRef]rootState) error {
	if d.maps.userRestricted == nil || d.maps.userRules == nil {
		return nil
	}
	wantRestricted := map[ProtectorInodeKey]uint8{}
	wantRules := map[ProtectorUserRuleKey]uint8{}
	for _, u := range db.Users {
		for _, p := range u.Paths {
			uids := u.AllowUsers[p]
			if len(uids) == 0 {
				continue
			}
			for target := range derived[rootRef{u.ID, p}].keys {
				wantRestricted[target] = 1
				for _, uid := range uids {
					wantRules[ProtectorUserRuleKey{Target: target, Uid: uid}] = 1
				}
			}
		}
	}
	if err := putAll(d.maps.userRules, wantRules); err != nil {
		return fmt.Errorf("updating user rules: %w", err)
	}
	if err := putAll(d.maps.userRestricted, wantRestricted); err != nil {
		return fmt.Errorf("updating user-restricted inodes: %w", err)
	}
	if err := syncMap(d.maps.userRestricted, wantRestricted); err != nil {
		return fmt.Errorf("syncing user-restricted inodes: %w", err)
	}
	if err := syncMap(d.maps.userRules, wantRules); err != nil {
		return fmt.Errorf("syncing user rules: %w", err)
	}
	return nil
}

// claimConflicts refuses a root that this change adds if any inode it
// resolves to is already protected without its user's bit: by another user,
// through a hard link another vault's session made, or for fsprotect itself.
// Claiming such an inode would lock it for both, and releasing the claim
// later (rmpath, userdel) would drop or widen the other protection.
func claimConflicts(scanned map[rootRef]rootScan, derived map[rootRef]rootState, live map[ProtectorInodeKey]uint64) error {
	for _, r := range slices.SortedFunc(maps.Keys(scanned), func(a, b rootRef) int { return strings.Compare(a.path, b.path) }) {
		if _, old := derived[r]; old || r.user == ownRoot {
			continue
		}
		bit := uint64(1) << r.user
		for _, k := range scanned[r].keys {
			if m, ok := live[k]; ok && m&bit == 0 {
				return fmt.Errorf("%s (or a file or mount inside it) is already protected for another vault or for fsprotect itself", r.path)
			}
		}
	}
	return nil
}

// scanRoots resolves every configured root, and fsprotect's own paths.
func (d *daemon) scanRoots(db *DB, mounts mountTable) (map[rootRef]rootScan, error) {
	scanned := map[rootRef]rootScan{}
	configured, found := 0, 0
	for _, u := range db.Users {
		for _, p := range u.Paths {
			configured++
			mask := u.maskOf(p)
			r := rootRef{u.ID, p}
			keys, err := scanRoot(p, u.Name, mask, mounts)
			scanned[r] = rootScan{mask, keys} // listed even when gone: still configured
			if err != nil {
				// A path this change adds must really be protected before
				// the client hears "protected now".
				if _, known := d.derived[r]; d.derived != nil && !known {
					return nil, fmt.Errorf("can't protect %s: %w", p, err)
				}
				log.Printf("warning: user %s: not protecting %s: %v. Whatever it protected before stays protected. "+
					"If it was deleted on purpose, remove it with: sudo fsprotect rmpath -user %s -path %s. "+
					"If it comes back (recreated, or its filesystem mounted), run: sudo fsprotect reload",
					u.Name, p, err, u.Name, p)
				continue
			}
			found++
		}
	}
	// Still start (and keep fsprotect's own files locked) when every path is
	// gone: failing here would leave the service down at boot over paths
	// that have nothing left to protect.
	if configured > 0 && found == 0 {
		log.Printf("warning: none of the %d configured path(s) exist; only fsprotect's own files are protected right now", configured)
	}

	// The daemon's own state: no session may touch it (mask 0). Anyone may
	// connect to the socket (write access, as for any socket); nobody may
	// delete, rename or chmod it.
	for _, p := range []string{d.dbDir, d.pinDir, d.sockPath} {
		key, err := inodeKeyFor(p, mounts, false)
		if err != nil {
			return nil, fmt.Errorf("locking %s: %w", p, err)
		}
		keys := []ProtectorInodeKey{key}
		if p == d.dbDir {
			// A hard link to the db made while the daemon was down would
			// otherwise reach the hashes under another name.
			if n := scanLinkedFiles(p, mounts, func(k ProtectorInodeKey) { keys = append(keys, k) }); n > 0 {
				log.Printf("warning: %d file(s) in %s have other hard links; every name of them is locked too", n, p)
			}
		}
		mask := uint64(0)
		if p == d.sockPath {
			mask = accessWrite
		}
		scanned[rootRef{ownRoot, p}] = rootScan{mask, keys}
	}
	// What starts protection at boot: anyone may read it (systemd has to),
	// nobody may change or remove it.
	for _, p := range findBootService(d.bootRoot).files {
		key, err := inodeKeyFor(p, mounts, false)
		if err != nil {
			return nil, fmt.Errorf("guarding the boot service: %s: %w", p, err)
		}
		scanned[rootRef{ownRoot, p}] = rootScan{accessRead, []ProtectorInodeKey{key}}
	}
	return scanned, nil
}

// scanRoot returns the inodes protecting path: the folder or file itself
// and, for a folder, the hard-linked files and mount roots inside it.
func scanRoot(path, owner string, mask uint64, mounts mountTable) ([]ProtectorInodeKey, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	key, err := inodeKeyFor(path, mounts, true)
	if err != nil {
		return nil, err
	}
	keys := []ProtectorInodeKey{key}
	if !fi.IsDir() {
		log.Printf("protecting file %s for user %s (others may: %s)", path, owner, accessName(mask))
		return keys, nil
	}
	linked := scanLinkedFiles(path, mounts, func(k ProtectorInodeKey) { keys = append(keys, k) })
	nested := nestedMounts(path, mounts)
	for _, mp := range nested {
		if k, err := inodeKeyFor(mp, mounts, true); err == nil {
			keys = append(keys, k)
		}
	}
	log.Printf("protecting dir %s for user %s (others may: %s; %d hard-linked file(s), %d mount(s) inside)",
		path, owner, accessName(mask), linked, len(nested))
	return keys, nil
}

// rawDevices returns the block devices under every filesystem in devs, and
// the disk-backed ones among those filesystems where it found none.
func rawDevices(devs map[uint64]uint8, mounts mountTable) (map[uint32]string, []mountInfo) {
	out := map[uint32]string{}
	var unknown []mountInfo
	done := map[uint64]bool{}
	for _, m := range mounts {
		dev := kdev(m.Major, m.Minor)
		if _, ok := devs[dev]; !ok || done[dev] {
			continue
		}
		done[dev] = true
		stack := blockDeviceStack(m)
		if len(stack) == 0 && diskBacked(m) {
			unknown = append(unknown, m)
		}
		maps.Copy(out, stack)
	}
	return out, unknown
}

// diskBacked guesses whether m's filesystem lives on a disk.
func diskBacked(m mountInfo) bool {
	switch m.FSType {
	case "zfs", "bcachefs", "btrfs":
		return true
	}
	return strings.HasPrefix(m.Source, "/dev/")
}

// store is the part of a BPF map that rule changes and logins use: the
// daemon passes the real maps, tests pass memory.
type store[K comparable, V any] interface {
	Put(K, V) error
	Delete(K) error // no error if the key isn't there
	Lookup(K) (V, bool, error)
	Entries() (map[K]V, error)
}

type bpfStore[K comparable, V any] struct{ m *ebpf.Map }

func (s bpfStore[K, V]) Put(k K, v V) error { return s.m.Put(k, v) }

func (s bpfStore[K, V]) Delete(k K) error {
	if err := s.m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	return nil
}

func (s bpfStore[K, V]) Lookup(k K) (V, bool, error) {
	var v V
	err := s.m.Lookup(k, &v)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return v, false, nil
	}
	return v, err == nil, err
}

func (s bpfStore[K, V]) Entries() (map[K]V, error) {
	out := map[K]V{}
	var k K
	var v V
	it := s.m.Iterate()
	for it.Next(&k, &v) {
		out[k] = v
	}
	return out, it.Err()
}

// daemonMaps are the maps the daemon keeps changing after start-up.
type daemonMaps struct {
	inodes         store[ProtectorInodeKey, uint64]
	devs           store[uint64, uint8]
	dirs           store[ProtectorInodeKey, uint8] // folders the boot service depends on
	raw            store[uint32, uint8]
	sessions       store[uint32, uint32]
	unlockedUIDs   store[uint32, uint64]
	unlockExpiry   store[uint32, uint64] // uid -> boot-clock ns the unlock ends
	appRestricted  store[ProtectorInodeKey, uint8]
	appRules       store[ProtectorAppRuleKey, uint8]
	userRestricted store[ProtectorInodeKey, uint8]
	userRules      store[ProtectorUserRuleKey, uint8]
}

func bpfMaps(o *ProtectorObjects) daemonMaps {
	return daemonMaps{
		inodes:         bpfStore[ProtectorInodeKey, uint64]{o.ProtectedInodes},
		devs:           bpfStore[uint64, uint8]{o.ProtectedDevs},
		dirs:           bpfStore[ProtectorInodeKey, uint8]{o.GuardedDirs},
		raw:            bpfStore[uint32, uint8]{o.RawDevices},
		sessions:       bpfStore[uint32, uint32]{o.Sessions},
		unlockedUIDs:   bpfStore[uint32, uint64]{o.UnlockedUids},
		unlockExpiry:   bpfStore[uint32, uint64]{o.UnlockExpiry},
		appRestricted:  bpfStore[ProtectorInodeKey, uint8]{o.AppRestrictedInodes},
		appRules:       bpfStore[ProtectorAppRuleKey, uint8]{o.AppRules},
		userRestricted: bpfStore[ProtectorInodeKey, uint8]{o.UserRestrictedInodes},
		userRules:      bpfStore[ProtectorUserRuleKey, uint8]{o.UserRules},
	}
}

func putAll[K comparable, V any](s store[K, V], entries map[K]V) error {
	for k, v := range entries {
		if err := s.Put(k, v); err != nil {
			return err
		}
	}
	return nil
}

// syncMap makes s hold exactly want: puts first, then deletes the rest.
func syncMap[K comparable, V any](s store[K, V], want map[K]V) error {
	if err := putAll(s, want); err != nil {
		return err
	}
	have, err := s.Entries()
	if err != nil {
		return err
	}
	for k := range have {
		if _, ok := want[k]; !ok {
			if err := s.Delete(k); err != nil {
				return err
			}
		}
	}
	return nil
}
