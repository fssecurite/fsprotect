package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"io/fs"
	"log"
	"maps"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
)

const (
	// Password and recovery-key hashes: Argon2id with RFC 9106's second
	// recommended setting. It
	// needs 64 MiB of memory per guess, which is what makes guessing on
	// graphics cards expensive if someone copies the database.
	kdfArgon2      = "argon2id"
	argonTime      = 3
	argonMemoryKiB = 64 * 1024
	argonThreads   = 4

	saltLen          = 16
	keyLen           = 32
	recoveryKeyBytes = 20 // 160 bits -> 32 base32 chars (8 groups of 4)

	maxVaultUsers  = 60 // user ids are bit positions in the BPF inode mask
	minPasswordLen = 8
	invalidUID     = ^uint32(0) // (uid_t)-1 is invalid on Linux

	// The top four mask bits: what a path allows everyone outside its owner's
	// session (the Linux permissions still decide who among them). Must
	// match ALLOW_CREATE, ALLOW_DELETE, ALLOW_READ and ALLOW_WRITE in protector.bpf.c.
	accessCreate = uint64(1) << 60
	accessDelete = uint64(1) << 61
	accessRead   = uint64(1) << 62
	accessWrite  = uint64(1) << 63
)

// User is one vault user: a name, optional bound Linux UID, a password hash,
// an optional recovery key hash, and the folders/files only an authenticated
// session of this user may touch.
type User struct {
	ID                 uint32   `json:"id"`
	Name               string   `json:"name"`
	UID                *uint32  `json:"uid,omitempty"`
	KDF                string   `json:"kdf"`
	Iterations         int      `json:"iterations"`           // Argon2id passes
	Memory             uint32   `json:"memory_kib,omitempty"` // Argon2id
	Threads            uint8    `json:"threads,omitempty"`    // Argon2id
	Salt               string   `json:"salt"`                 // base64
	Hash               string   `json:"hash"`                 // base64
	RecoveryKDF        string   `json:"recovery_kdf,omitempty"`
	RecoveryIterations int      `json:"recovery_iterations,omitempty"`
	RecoveryMemory     uint32   `json:"recovery_memory_kib,omitempty"`
	RecoveryThreads    uint8    `json:"recovery_threads,omitempty"`
	RecoverySalt       string   `json:"recovery_salt,omitempty"`
	RecoveryHash       string   `json:"recovery_hash,omitempty"`
	Paths              []string `json:"paths"`
	// Access: what everyone outside the user's session may do at a path
	// ("read", "write", "create", "delete", etc.). Paths not listed allow nothing.
	Access map[string]string `json:"access,omitempty"`
	// Apps: optional executable allowlist per path (absolute binary paths).
	// When non-empty for a path, -allow only applies to those executables.
	Apps map[string][]string `json:"apps,omitempty"`
	// AllowUsers: optional Linux UID allowlist per path.
	// When non-empty for a path, -allow only applies to those Linux UIDs.
	AllowUsers map[string][]uint32 `json:"allow_users,omitempty"`
}

// DB is the on-disk user database (JSON, mode 0600).
type DB struct {
	Version int     `json:"version"`
	Users   []*User `json:"users"`
}

var validName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)

// Folders whose loss would make the machine unusable; refuse to lock them.
var systemDirs = map[string]bool{
	"/": true, "/bin": true, "/boot": true, "/dev": true, "/etc": true,
	"/lib": true, "/lib32": true, "/lib64": true, "/proc": true, "/run": true,
	"/sbin": true, "/sys": true, "/usr": true, "/usr/bin": true,
	"/usr/lib": true, "/usr/lib64": true, "/usr/sbin": true, "/var": true,
}

// loadDB reads the database. A missing file yields an empty DB when
// allowMissing is set (for useradd), and an error otherwise.
func loadDB(path string, allowMissing bool) (*DB, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) && allowMissing {
		return &DB{Version: 1}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading user db: %w", err)
	}
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
		log.Printf("warning: %s is readable by other users (mode %v); run: sudo chmod 600 %s",
			path, fi.Mode().Perm(), path)
	}
	var db DB
	if err := json.Unmarshal(data, &db); err != nil {
		return nil, fmt.Errorf("parsing user db %s: %w", path, err)
	}
	// Two users with one id would share a mask bit, and so each other's paths.
	ids, names := map[uint32]bool{}, map[string]bool{}
	uids := map[uint32]string{}
	for _, u := range db.Users {
		switch {
		case u == nil:
			return nil, fmt.Errorf("user db %s: empty user entry", path)
		case u.ID >= maxVaultUsers:
			return nil, fmt.Errorf("user db %s: user %q has invalid id %d", path, u.Name, u.ID)
		case ids[u.ID]:
			return nil, fmt.Errorf("user db %s: id %d is used twice", path, u.ID)
		case names[u.Name]:
			return nil, fmt.Errorf("user db %s: user %q appears twice", path, u.Name)
		case !validName.MatchString(u.Name):
			return nil, fmt.Errorf("user db %s: invalid user name %q", path, u.Name)
		case u.UID != nil && *u.UID == invalidUID:
			return nil, fmt.Errorf("user db %s: user %q has invalid uid %d", path, u.Name, *u.UID)
		case u.UID != nil && uids[*u.UID] != "":
			return nil, fmt.Errorf("user db %s: linux uid %d appears twice (users %q and %q)", path, *u.UID, uids[*u.UID], u.Name)
		}
		// Hashes of any other kind (PBKDF2, from versions before Argon2id)
		// aren't read: say so, rather than refuse every login silently.
		if u.KDF != kdfArgon2 || (u.RecoveryHash != "" && u.RecoveryKDF != kdfArgon2) {
			return nil, fmt.Errorf("user db %s: user %q has a password hash from an older fsprotect version (%s), which this version doesn't read. "+
				"With the daemon stopped, move the file away (sudo mv %s %s.old) and create the users again with useradd",
				path, u.Name, u.KDF, path, path)
		}
		for p, a := range u.Access {
			if _, _, err := parseAccess(a); err != nil {
				return nil, fmt.Errorf("user db %s: user %q, %s: %w", path, u.Name, p, err)
			}
		}
		for p, apps := range u.Apps {
			for _, exe := range apps {
				if exe == "" || !filepath.IsAbs(exe) {
					return nil, fmt.Errorf("user db %s: user %q, %s: invalid app path %q (must be absolute)", path, u.Name, p, exe)
				}
			}
		}
		for p, uids := range u.AllowUsers {
			for _, uid := range uids {
				if uid == invalidUID {
					return nil, fmt.Errorf("user db %s: user %q, %s: invalid allowed uid %d", path, u.Name, p, uid)
				}
			}
		}
		ids[u.ID], names[u.Name] = true, true
		if u.UID != nil {
			uids[*u.UID] = u.Name
		}
	}
	return &db, nil
}

// save writes the database atomically with mode 0600.
func (db *DB) save(path string) error {
	data, err := json.MarshalIndent(db, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(path, append(data, '\n'), 0o600, 0o700); err != nil {
		return fmt.Errorf("writing user db: %w", err)
	}
	return nil
}

// writeFileAtomic replaces path with data: a crash leaves either the old or
// the new file, never a torn one. Missing folders are made with dirPerm.
func writeFileAtomic(path string, data []byte, perm, dirPerm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".fsprotect-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// Make the rename itself durable.
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

func (db *DB) find(name string) *User {
	for _, u := range db.Users {
		if u.Name == name {
			return u
		}
	}
	return nil
}

func (db *DB) findID(id uint32) *User {
	for _, u := range db.Users {
		if u.ID == id {
			return u
		}
	}
	return nil
}

func (db *DB) findUID(uid uint32) *User {
	for _, u := range db.Users {
		if u.UID != nil && *u.UID == uid {
			return u
		}
	}
	return nil
}

func cloneUID(uid *uint32) *uint32 {
	if uid == nil {
		return nil
	}
	v := *uid
	return &v
}

// checkUIDFree rejects invalid or duplicate Linux UID bindings across users.
func (db *DB) checkUIDFree(name string, uid *uint32) error {
	if uid == nil {
		return nil
	}
	if *uid == invalidUID {
		return fmt.Errorf("invalid linux uid %d", *uid)
	}
	if other := db.findUID(*uid); other != nil && other.Name != name {
		return fmt.Errorf("linux uid %d is already bound to user %q", *uid, other.Name)
	}
	return nil
}

// bindUID validates uid and binds u to it unless u is already bound to a
// different Linux UID. It reports whether u's UID changed.
func (db *DB) bindUID(u *User, uid *uint32) (bool, error) {
	if uid == nil {
		return false, nil
	}
	if err := db.checkUIDFree(u.Name, uid); err != nil {
		return false, err
	}
	if u.UID != nil {
		if *u.UID != *uid {
			return false, fmt.Errorf("user %q is bound to linux uid %d, not %d", u.Name, *u.UID, *uid)
		}
		return false, nil
	}
	u.UID = cloneUID(uid)
	return true, nil
}

// clone returns a deep copy, so a change can be tried before it is kept.
func (db *DB) clone() *DB {
	out := &DB{Version: db.Version}
	for _, u := range db.Users {
		c := *u
		c.UID = cloneUID(u.UID)
		c.Paths = slices.Clone(u.Paths)
		c.Access = maps.Clone(u.Access)
		if u.Apps != nil {
			c.Apps = make(map[string][]string, len(u.Apps))
			for p, list := range u.Apps {
				c.Apps[p] = slices.Clone(list)
			}
		}
		if u.AllowUsers != nil {
			c.AllowUsers = make(map[string][]uint32, len(u.AllowUsers))
			for p, list := range u.AllowUsers {
				c.AllowUsers[p] = slices.Clone(list)
			}
		}
		out.Users = append(out.Users, &c)
	}
	return out
}

func (u *User) info() userInfo {
	info := userInfo{ID: u.ID, Name: u.Name, UID: cloneUID(u.UID), Paths: slices.Clone(u.Paths)}
	for _, p := range u.Paths {
		if a := u.accessOf(p); a != 0 {
			if info.Access == nil {
				info.Access = map[string]string{}
			}
			info.Access[p] = accessName(a)
		}
		if len(u.Apps[p]) > 0 {
			if info.Apps == nil {
				info.Apps = map[string][]string{}
			}
			info.Apps[p] = slices.Clone(u.Apps[p])
		}
		if len(u.AllowUsers[p]) > 0 {
			if info.AllowUsers == nil {
				info.AllowUsers = map[string][]uint32{}
			}
			info.AllowUsers[p] = slices.Clone(u.AllowUsers[p])
		}
	}
	return info
}

// normalizeApps resolves executable names or paths (e.g. "nginx", "/usr/bin/nano")
// to canonical regular-file paths. Passing ["none"] returns clear=true.
func normalizeApps(in []string) (apps []string, clear bool, err error) {
	if len(in) == 0 {
		return nil, false, nil
	}
	var raw []string
	for _, item := range in {
		if s := strings.TrimSpace(item); s != "" {
			raw = append(raw, s)
		}
	}
	if len(raw) == 0 {
		return nil, false, nil
	}
	if len(raw) == 1 && strings.EqualFold(raw[0], "none") {
		return nil, true, nil
	}
	for _, name := range raw {
		if strings.EqualFold(name, "none") {
			return nil, false, errors.New("cannot combine 'none' with executable names in -allow-apps")
		}
		resolved, err := resolveAppPath(name)
		if err != nil {
			return nil, false, err
		}
		if !slices.Contains(apps, resolved) {
			apps = append(apps, resolved)
		}
	}
	slices.Sort(apps)
	return apps, false, nil
}

func resolveAppPath(name string) (string, error) {
	var candidate string
	if strings.Contains(name, "/") {
		abs, err := filepath.Abs(name)
		if err != nil {
			return "", err
		}
		candidate = abs
	} else {
		if p, err := exec.LookPath(name); err == nil {
			candidate = p
		} else {
			for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
				p := filepath.Join(dir, name)
				if _, err := os.Stat(p); err == nil {
					candidate = p
					break
				}
			}
			if candidate == "" {
				return "", fmt.Errorf("app executable %q not found (pass its full path)", name)
			}
		}
	}
	real, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("app executable %q: %w", name, err)
	}
	fi, err := os.Stat(real)
	if err != nil {
		return "", fmt.Errorf("app executable %q: %w", name, err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("app executable %q (%s) must be a regular file", name, real)
	}
	return real, nil
}

// setApps sets or clears the executable allowlist for paths, which u must already protect.
func (u *User) setApps(paths, apps []string, clear bool) (int, error) {
	if !clear && len(apps) == 0 {
		return 0, nil
	}
	changed := 0
	for _, p := range paths {
		if !slices.Contains(u.Paths, p) {
			return 0, fmt.Errorf("%s is not protected by user %q", p, u.Name)
		}
		if clear {
			if _, ok := u.Apps[p]; ok {
				delete(u.Apps, p)
				changed++
			}
			continue
		}
		if slices.Equal(u.Apps[p], apps) {
			continue
		}
		if u.Apps == nil {
			u.Apps = map[string][]string{}
		}
		u.Apps[p] = slices.Clone(apps)
		changed++
	}
	return changed, nil
}

// normalizeAllowUsers resolves Linux usernames or numeric UIDs for -allow-users.
// Passing ["none"] returns clear=true.
func normalizeAllowUsers(in []string) (uids []uint32, clear bool, err error) {
	if len(in) == 0 {
		return nil, false, nil
	}
	var raw []string
	for _, item := range in {
		if s := strings.TrimSpace(item); s != "" {
			raw = append(raw, s)
		}
	}
	if len(raw) == 0 {
		return nil, false, nil
	}
	if len(raw) == 1 && strings.EqualFold(raw[0], "none") {
		return nil, true, nil
	}
	for _, name := range raw {
		if strings.EqualFold(name, "none") {
			return nil, false, errors.New("cannot combine 'none' with user names in -allow-users")
		}
		var uid uint32
		if parsed, ok := parseUID(name); ok {
			uid = parsed
		} else if sysU, err := user.Lookup(name); err == nil {
			parsed, ok := parseUID(sysU.Uid)
			if !ok {
				return nil, false, fmt.Errorf("invalid uid %q for user %q", sysU.Uid, name)
			}
			uid = parsed
		} else {
			return nil, false, fmt.Errorf("system user %q not found (pass a valid username or numeric UID)", name)
		}
		if !slices.Contains(uids, uid) {
			uids = append(uids, uid)
		}
	}
	slices.Sort(uids)
	return uids, false, nil
}

// setAllowUsers sets or clears the Linux UID allowlist for paths, which u must already protect.
func (u *User) setAllowUsers(paths []string, uids []uint32, clear bool) (int, error) {
	if !clear && len(uids) == 0 {
		return 0, nil
	}
	changed := 0
	for _, p := range paths {
		if !slices.Contains(u.Paths, p) {
			return 0, fmt.Errorf("%s is not protected by user %q", p, u.Name)
		}
		if clear {
			if _, ok := u.AllowUsers[p]; ok {
				delete(u.AllowUsers, p)
				changed++
			}
			continue
		}
		if slices.Equal(u.AllowUsers[p], uids) {
			continue
		}
		if u.AllowUsers == nil {
			u.AllowUsers = map[string][]uint32{}
		}
		u.AllowUsers[p] = slices.Clone(uids)
		changed++
	}
	return changed, nil
}

// parseAccess reads an -allow value: none, read, write, create, delete, or
// comma-separated combinations (plus rw and all).
func parseAccess(s string) (bits uint64, name string, err error) {
	for _, part := range strings.Split(s, ",") {
		switch strings.ToLower(strings.TrimSpace(part)) {
		case "", "none":
		case "read", "r":
			bits |= accessRead
		case "write", "w":
			bits |= accessWrite
		case "rw", "read-write":
			bits |= accessRead | accessWrite
		case "create", "c":
			bits |= accessCreate
		case "delete", "d":
			bits |= accessDelete
		case "all":
			bits |= accessRead | accessWrite | accessCreate | accessDelete
		default:
			return 0, "", fmt.Errorf("unknown access %q: use none, read, write, create, delete or all", part)
		}
	}
	return bits, accessName(bits), nil
}

func accessName(bits uint64) string {
	var names []string
	if bits&accessRead != 0 {
		names = append(names, "read")
	}
	if bits&accessWrite != 0 {
		names = append(names, "write")
	}
	if bits&accessCreate != 0 {
		names = append(names, "create")
	}
	if bits&accessDelete != 0 {
		names = append(names, "delete")
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ",")
}

// maskOf is the protected_inodes mask for u's path p: u's own bit, plus the
// access p allows everyone outside u's session.
func (u *User) maskOf(p string) uint64 {
	return 1<<u.ID | u.accessOf(p)
}

// accessOf returns the access bits path p allows outside u's session.
func (u *User) accessOf(p string) uint64 {
	bits, _, _ := parseAccess(u.Access[p]) // checked by loadDB and setAccess
	return bits
}

// setAccess sets what everyone outside u's session may do at paths, which u
// must already protect. It returns how many paths changed.
func (u *User) setAccess(paths []string, access string) (int, error) {
	bits, name, err := parseAccess(access)
	if err != nil {
		return 0, err
	}
	changed := 0
	for _, p := range paths {
		if !slices.Contains(u.Paths, p) {
			return 0, fmt.Errorf("%s is not protected by user %q", p, u.Name)
		}
		if u.accessOf(p) == bits {
			continue
		}
		if bits == 0 {
			delete(u.Access, p)
		} else {
			if u.Access == nil {
				u.Access = map[string]string{}
			}
			u.Access[p] = name
		}
		changed++
	}
	return changed, nil
}

func (db *DB) list() []userInfo {
	var out []userInfo
	for _, u := range db.Users {
		out = append(out, u.info())
	}
	return out
}

// checkOwnership refuses folders or files another user already protects (or
// paths that overlap or hard-link to them). A protected path has exactly one
// owner, so adding a user can never lock out or open someone else's.
func (db *DB) checkOwnership(name string, paths []string) error {
	for _, p := range paths {
		pInfo, pErr := os.Stat(p)
		for _, u := range db.Users {
			if u.Name == name {
				continue
			}
			for _, existing := range u.Paths {
				if p == existing {
					return fmt.Errorf("%s is already protected by user %q", p, u.Name)
				}
				if pathsOverlap(p, existing) {
					return fmt.Errorf("%s overlaps with %s, already protected by user %q", p, existing, u.Name)
				}
				if pErr == nil {
					if eInfo, err := os.Stat(existing); err == nil && os.SameFile(pInfo, eInfo) {
						return fmt.Errorf("%s refers to the same file as %s, already protected by user %q", p, existing, u.Name)
					}
				}
			}
		}
	}
	return nil
}

// isWithin reports whether p is root or lies under it. Both are clean
// absolute paths.
func isWithin(p, root string) bool {
	return p == root || strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/")
}

func pathsOverlap(a, b string) bool {
	return isWithin(a, b) || isWithin(b, a)
}

// addUser creates a user with the lowest free id (skipping reserved ones)
// and generates a recovery key. The plaintext recovery key is returned once
// and only its salted hash is stored.
func (db *DB) addUser(name string, password secret, paths []string, reserved ...uint32) (*User, string, error) {
	if !validName.MatchString(name) {
		return nil, "", fmt.Errorf("invalid user name %q: use 1-32 letters, digits, '.', '_' or '-'", name)
	}
	if db.find(name) != nil {
		return nil, "", fmt.Errorf("user %q already exists (use addpath to add paths)", name)
	}
	if err := db.checkOwnership(name, paths); err != nil {
		return nil, "", err
	}
	used := map[uint32]bool{}
	for _, id := range reserved {
		used[id] = true
	}
	for _, u := range db.Users {
		used[u.ID] = true
	}
	id := uint32(0)
	for used[id] {
		id++
	}
	if id >= maxVaultUsers {
		if len(reserved) > 0 {
			return nil, "", fmt.Errorf("no user id free (%d users max; ids of users deleted since the daemon started are free again after a restart)", maxVaultUsers)
		}
		return nil, "", fmt.Errorf("user db is full (%d users max)", maxVaultUsers)
	}
	u := &User{ID: id, Name: name, Paths: []string{}}
	if err := u.setPassword(password); err != nil {
		return nil, "", err
	}
	recKey, err := u.generateRecoveryKey()
	if err != nil {
		return nil, "", err
	}
	for _, p := range paths {
		if !slices.Contains(u.Paths, p) {
			u.Paths = append(u.Paths, p)
		}
	}
	db.Users = append(db.Users, u)
	return u, recKey, nil
}

// removeUser deletes the user called name, with all of its paths and their
// access settings, password hash and recovery key hash.
func (db *DB) removeUser(name string) (*User, error) {
	i := slices.IndexFunc(db.Users, func(u *User) bool { return u.Name == name })
	if i < 0 {
		return nil, fmt.Errorf("no user %q", name)
	}
	u := db.Users[i]
	db.Users = slices.Delete(db.Users, i, i+1)
	return u, nil
}

// deletedUsers lists the users of cur that next no longer has, as mask bits.
func deletedUsers(cur, next *DB) uint64 {
	var bits uint64
	for _, u := range cur.Users {
		if next.findID(u.ID) == nil {
			bits |= 1 << u.ID
		}
	}
	return bits
}

// addPaths gives u more protected folders or files and returns how many were new.
func (db *DB) addPaths(u *User, paths []string) (int, error) {
	if err := db.checkOwnership(u.Name, paths); err != nil {
		return 0, err
	}
	added := 0
	for _, p := range paths {
		if !slices.Contains(u.Paths, p) {
			u.Paths = append(u.Paths, p)
			added++
		}
	}
	return added, nil
}

// applyAddPaths optionally binds u's Linux UID, adds paths, updates access
// if allow is non-empty, and updates app/user allowlists if requested.
// It reports whether u changed.
func (db *DB) applyAddPaths(u *User, uid *uint32, paths []string, allow string, apps []string, clearApps bool, allowUsers []uint32, clearUsers bool) (bool, error) {
	uidChanged, err := db.bindUID(u, uid)
	if err != nil {
		return false, err
	}
	added, err := db.addPaths(u, paths)
	if err != nil {
		return false, err
	}
	accessChanged := 0
	if allow != "" {
		if accessChanged, err = u.setAccess(paths, allow); err != nil {
			return false, err
		}
	}
	appsChanged, err := u.setApps(paths, apps, clearApps)
	if err != nil {
		return false, err
	}
	usersChanged, err := u.setAllowUsers(paths, allowUsers, clearUsers)
	if err != nil {
		return false, err
	}
	return uidChanged || added > 0 || accessChanged > 0 || appsChanged > 0 || usersChanged > 0, nil
}

// removePaths removes protected folders or files from u and returns how many
// were removed. Paths that no longer exist on disk can still be removed.
func (db *DB) removePaths(u *User, paths []string) (int, error) {
	var targets []string
	for _, p := range paths {
		norm, err := normalizePathAllowMissing(p)
		if err != nil {
			return 0, err
		}
		if !slices.Contains(u.Paths, norm) {
			return 0, fmt.Errorf("%s is not protected by user %q", norm, u.Name)
		}
		if !slices.Contains(targets, norm) {
			targets = append(targets, norm)
		}
	}
	removed := 0
	for _, t := range targets {
		if idx := slices.Index(u.Paths, t); idx >= 0 {
			u.Paths = slices.Delete(u.Paths, idx, idx+1)
			delete(u.Access, t)
			delete(u.Apps, t)
			delete(u.AllowUsers, t)
			removed++
		}
	}
	if u.Paths == nil {
		u.Paths = []string{}
	}
	return removed, nil
}

// replacePath updates one protected path of u from oldPath to newPath.
func (db *DB) replacePath(u *User, oldPath, newPath string) error {
	oldNorm, err := normalizePathAllowMissing(oldPath)
	if err != nil {
		return err
	}
	idx := slices.Index(u.Paths, oldNorm)
	if idx < 0 {
		return fmt.Errorf("%s is not protected by user %q", oldNorm, u.Name)
	}
	cleanNew, err := normalizePaths([]string{newPath})
	if err != nil {
		return err
	}
	newNorm := cleanNew[0]
	if err := db.checkOwnership(u.Name, []string{newNorm}); err != nil {
		return err
	}
	access, hadAccess := u.Access[oldNorm]
	appList, hadApps := u.Apps[oldNorm]
	userList, hadUsers := u.AllowUsers[oldNorm]
	delete(u.Access, oldNorm)
	delete(u.Apps, oldNorm)
	delete(u.AllowUsers, oldNorm)
	if newNorm != oldNorm && slices.Contains(u.Paths, newNorm) {
		u.Paths = slices.Delete(u.Paths, idx, idx+1)
		return nil
	}
	u.Paths[idx] = newNorm
	if hadAccess {
		u.Access[newNorm] = access // the new path keeps the old one's access
	}
	if hadApps {
		u.Apps[newNorm] = appList
	}
	if hadUsers {
		u.AllowUsers[newNorm] = userList
	}
	return nil
}

// setPaths replaces u's entire list of protected paths.
func (db *DB) setPaths(u *User, paths []string) error {
	if len(paths) == 0 {
		return errors.New("at least one path is required")
	}
	if err := db.checkOwnership(u.Name, paths); err != nil {
		return err
	}
	next := make([]string, 0, len(paths))
	for _, p := range paths {
		if !slices.Contains(next, p) {
			next = append(next, p)
		}
	}
	u.Paths = next
	for p := range u.Access {
		if !slices.Contains(next, p) {
			delete(u.Access, p)
		}
	}
	for p := range u.Apps {
		if !slices.Contains(next, p) {
			delete(u.Apps, p)
		}
	}
	for p := range u.AllowUsers {
		if !slices.Contains(next, p) {
			delete(u.AllowUsers, p)
		}
	}
	return nil
}

// secretHash is a salted Argon2id hash of a password or a recovery key, as
// stored in a User's KDF/Iterations/Salt/Hash (or Recovery*) fields.
type secretHash struct {
	kdf        string
	iterations int
	memory     uint32
	threads    uint8
	salt       string // base64
	hash       string // base64
}

func (u *User) passwordHash() secretHash {
	return secretHash{u.KDF, u.Iterations, u.Memory, u.Threads, u.Salt, u.Hash}
}

func (u *User) recoveryHash() secretHash {
	return secretHash{u.RecoveryKDF, u.RecoveryIterations, u.RecoveryMemory, u.RecoveryThreads, u.RecoverySalt, u.RecoveryHash}
}

func (u *User) setPasswordHash(h secretHash) {
	u.KDF, u.Iterations, u.Memory, u.Threads, u.Salt, u.Hash = h.kdf, h.iterations, h.memory, h.threads, h.salt, h.hash
}

func (u *User) setRecoveryHash(h secretHash) {
	u.RecoveryKDF, u.RecoveryIterations, u.RecoveryMemory, u.RecoveryThreads, u.RecoverySalt, u.RecoveryHash =
		h.kdf, h.iterations, h.memory, h.threads, h.salt, h.hash
}

// maxHashes caps the hashes running at once: each takes 64 MiB of memory for
// a moment (and about 50 ms on 4 cores).
const maxHashes = 2

var hashSlots = make(chan struct{}, maxHashes)

// argonKey is the only caller of Argon2id, so that every hash (logins, new
// users, password changes) counts towards maxHashes. Afterwards it hands the
// memory back to the system, or the daemon would sit at its peak.
func argonKey(sec secret, salt []byte, time, memory uint32, threads uint8, n uint32) []byte {
	hashSlots <- struct{}{}
	key := argon2.IDKey(sec, salt, time, memory, threads, n)
	<-hashSlots
	if len(hashSlots) == 0 {
		debug.FreeOSMemory()
	}
	return key
}

func hashSecret(sec secret) (secretHash, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return secretHash{}, err
	}
	key := argonKey(sec, salt, argonTime, argonMemoryKiB, argonThreads, keyLen)
	return secretHash{
		kdf:        kdfArgon2,
		iterations: argonTime,
		memory:     argonMemoryKiB,
		threads:    argonThreads,
		salt:       base64.StdEncoding.EncodeToString(salt),
		hash:       base64.StdEncoding.EncodeToString(key),
	}, nil
}

// matches reports whether sec hashes to h. Every setting is bounded, so an
// edited database can't make one check take minutes or gigabytes.
func (h secretHash) matches(sec secret) bool {
	salt, err1 := base64.StdEncoding.DecodeString(h.salt)
	want, err2 := base64.StdEncoding.DecodeString(h.hash)
	// A hash is 32 bytes; a longer one (an edited db) would only make each
	// check slower.
	if err1 != nil || err2 != nil || len(want) == 0 || len(want) > 64 {
		return false
	}
	if h.kdf != kdfArgon2 || h.iterations < 1 || h.iterations > 10 ||
		h.memory < 8*1024 || h.memory > 256*1024 || h.threads < 1 || h.threads > 16 {
		return false
	}
	got := argonKey(sec, salt, uint32(h.iterations), h.memory, h.threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// checkSecret checks sec against h, spending the same time when the user
// (or their hash) doesn't exist, so timing doesn't reveal which names do.
func checkSecret(h secretHash, known bool, sec secret) bool {
	if !known {
		h = dummyUser().passwordHash()
	}
	return h.matches(sec) && known
}

func (u *User) setPassword(password secret) error {
	if len(password) < minPasswordLen {
		return fmt.Errorf("password must be at least %d characters", minPasswordLen)
	}
	sh, err := hashSecret(password)
	if err != nil {
		return err
	}
	u.setPasswordHash(sh)
	return nil
}

// normalizeRecoveryKey drops separators and upper-cases letters, into a new
// secret the caller wipes.
func normalizeRecoveryKey(key secret) secret {
	out := make(secret, 0, len(key))
	for _, c := range key {
		switch {
		case c == '-', c == ' ', c == '\t', c == '\r', c == '\n':
		case c >= 'a' && c <= 'z':
			out = append(out, c-('a'-'A'))
		default:
			out = append(out, c)
		}
	}
	return out
}

func (u *User) generateRecoveryKey() (string, error) {
	raw := make([]byte, recoveryKeyBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	groups := make([]string, 0, len(encoded)/4+1)
	for i := 0; i < len(encoded); i += 4 {
		end := min(i+4, len(encoded))
		groups = append(groups, encoded[i:end])
	}
	formatted := strings.Join(groups, "-")
	norm := normalizeRecoveryKey(secret(formatted))
	defer norm.wipe()
	sh, err := hashSecret(norm)
	if err != nil {
		return "", err
	}
	u.setRecoveryHash(sh)
	return formatted, nil
}

// dummyUser lets checkPassword and checkRecoveryKey spend the same time on an
// unknown user name (or missing recovery hash), so response timing does not
// reveal which names exist.
// It is made on first use, not at start-up: an Argon2id hash takes 64 MiB,
// which every CLI command would otherwise pay for.
var dummyUser = sync.OnceValue(func() *User {
	u := &User{}
	if err := u.setPassword(secret("dummy-password-never-matches")); err != nil {
		panic(err)
	}
	return u
})

// checkPassword reports whether password is right for u. u may be nil.
func checkPassword(u *User, password secret) bool {
	if u == nil {
		return checkSecret(secretHash{}, false, password)
	}
	return checkSecret(u.passwordHash(), true, password)
}

// checkRecoveryKey reports whether key matches u's recovery key. u may be nil.
func checkRecoveryKey(u *User, key secret) bool {
	if u == nil || u.RecoveryHash == "" {
		return checkSecret(secretHash{}, false, key)
	}
	norm := normalizeRecoveryKey(key)
	defer norm.wipe()
	return checkSecret(u.recoveryHash(), true, norm)
}

func isVirtualFSPath(p string) bool {
	for _, root := range []string{"/proc", "/sys", "/dev"} {
		if isWithin(p, root) {
			return true
		}
	}
	return false
}

// normalizePaths turns user-supplied paths into absolute, symlink-free paths
// of existing directories or regular files, refusing system folders.
func normalizePaths(in []string) ([]string, error) {
	return normalizePathsKind(in, false)
}

// normalizeFiles is like normalizePaths, but requires each path to be a regular file.
func normalizeFiles(in []string) ([]string, error) {
	return normalizePathsKind(in, true)
}

func normalizePathsKind(in []string, filesOnly bool) ([]string, error) {
	var out []string
	for _, p := range in {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		real, err := filepath.EvalSymlinks(abs)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%s does not exist; create it first (protection is tied to the folder or file itself)", abs)
		}
		if err != nil {
			return nil, err
		}
		if systemDirs[real] || isVirtualFSPath(real) {
			return nil, fmt.Errorf("refusing to protect %s: locking it would break the system", real)
		}
		fi, err := os.Stat(real)
		if err != nil {
			return nil, err
		}
		if filesOnly {
			if !fi.Mode().IsRegular() {
				if fi.IsDir() {
					return nil, fmt.Errorf("%s is a directory; use -path for directories", real)
				}
				return nil, fmt.Errorf("refusing to protect %s: must be a regular file", real)
			}
		} else if !fi.IsDir() && !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("refusing to protect %s: must be a directory or regular file", real)
		}
		if !slices.Contains(out, real) {
			out = append(out, real)
		}
	}
	warnIfInside(out)
	return out, nil
}

// normalizePathAllowMissing resolves symlinks when the path exists, or on its
// deepest existing ancestor when the target has already been deleted.
func normalizePathAllowMissing(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real, nil
	}
	var tail []string
	cur := abs
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				real = filepath.Join(real, tail[i])
			}
			return real, nil
		}
	}
}

// warnIfInside warns when the fsprotect binary itself would be locked away,
// because then nobody could run "fsprotect login" while the daemon is up.
func warnIfInside(paths []string) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	for _, p := range paths {
		if isWithin(exe, p) {
			log.Printf("warning: %s is covered by protected path %s; 'fsprotect login' will be blocked. "+
				"Install the binary elsewhere, e.g. sudo install fsprotect /usr/local/bin/", exe, p)
		}
	}
}
