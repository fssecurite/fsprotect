package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// memStore stands in for a BPF map.
type memStore[K comparable, V any] struct {
	mu sync.Mutex
	m  map[K]V
}

func newMem[K comparable, V any]() *memStore[K, V] { return &memStore[K, V]{m: map[K]V{}} }

func (s *memStore[K, V]) Put(k K, v V) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = v
	return nil
}

func (s *memStore[K, V]) Delete(k K) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
	return nil
}

func (s *memStore[K, V]) Lookup(k K) (V, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[k]
	return v, ok, nil
}

func (s *memStore[K, V]) Entries() (map[K]V, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[K]V, len(s.m))
	for k, v := range s.m {
		out[k] = v
	}
	return out, nil
}

func (s *memStore[K, V]) get(k K) (V, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[k]
	return v, ok
}

type featureEnv struct {
	t              *testing.T
	d              *daemon
	inodes         *memStore[ProtectorInodeKey, uint64]
	sessions       *memStore[uint32, uint32]
	unlockedUIDs   *memStore[uint32, uint64]
	unlockExpiry   *memStore[uint32, uint64]
	appRestricted  *memStore[ProtectorInodeKey, uint8]
	appRules       *memStore[ProtectorAppRuleKey, uint8]
	userRestricted *memStore[ProtectorInodeKey, uint8]
	userRules      *memStore[ProtectorUserRuleKey, uint8]
	base           string
	root           *unix.Ucred
}

// newFeatureEnv runs a daemon on temporary folders, with memory in place of
// the BPF maps: everything but the kernel side.
func newFeatureEnv(t *testing.T) *featureEnv {
	buf := captureLog(t)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("daemon log:\n%s", buf)
		}
	})
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dbDir := filepath.Join(base, "etc-fsprotect")
	pinDir := filepath.Join(base, "pins")
	for _, dir := range []string{dbDir, pinDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	e := &featureEnv{
		t: t, base: base,
		inodes:         newMem[ProtectorInodeKey, uint64](),
		sessions:       newMem[uint32, uint32](),
		unlockedUIDs:   newMem[uint32, uint64](),
		unlockExpiry:   newMem[uint32, uint64](),
		appRestricted:  newMem[ProtectorInodeKey, uint8](),
		appRules:       newMem[ProtectorAppRuleKey, uint8](),
		userRestricted: newMem[ProtectorInodeKey, uint8](),
		userRules:      newMem[ProtectorUserRuleKey, uint8](),
		root:           &unix.Ucred{Pid: int32(os.Getpid()), Uid: 0},
	}
	e.d = &daemon{
		dbPath: filepath.Join(dbDir, "fsprotect.db"), dbDir: dbDir, pinDir: pinDir,
		sockPath: filepath.Join(base, "fsprotect.sock"),
		db:       &DB{Version: 1},
		stopped:  make(chan struct{}),
		maps: daemonMaps{
			inodes: e.inodes, sessions: e.sessions, unlockedUIDs: e.unlockedUIDs, unlockExpiry: e.unlockExpiry,
			appRestricted: e.appRestricted, appRules: e.appRules,
			userRestricted: e.userRestricted, userRules: e.userRules,
			devs: newMem[uint64, uint8](), raw: newMem[uint32, uint8](),
		},
	}
	ln, err := listen(e.d.sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go e.d.serve(ln)
	// What start() does before attaching: protect the configured paths and
	// fsprotect's own folders.
	e.d.changeMu.Lock()
	err = e.d.applyRules(e.d.snapshot(), nil, 0)
	e.d.changeMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *featureEnv) mkdir(rel string) string {
	p := filepath.Join(e.base, rel)
	if err := os.MkdirAll(p, 0o755); err != nil {
		e.t.Fatal(err)
	}
	return p
}

func (e *featureEnv) mkfile(rel string) string {
	p := filepath.Join(e.base, rel)
	e.mkdir(filepath.Dir(rel))
	if err := os.WriteFile(p, []byte("secret\n"), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return p
}

func (e *featureEnv) key(path string) ProtectorInodeKey {
	mounts, err := readMounts()
	if err != nil {
		e.t.Fatal(err)
	}
	k, err := inodeKeyFor(path, mounts, true)
	if err != nil {
		e.t.Fatal(err)
	}
	return k
}

// asRoot sends a root-only request, as sudo would.
func (e *featureEnv) asRoot(req request) response {
	return e.d.dispatch(e.root, req)
}

// asUser sends a request over the socket as this (non-root) test process.
func (e *featureEnv) asUser(req request) response {
	resp, err := sendRequest(e.d.sockPath, req)
	if err != nil {
		e.t.Fatal(err)
	}
	return *resp
}

func (e *featureEnv) ok(what string, r response) response {
	e.t.Helper()
	if !r.OK {
		e.t.Fatalf("%s failed: %s", what, r.Error)
	}
	return r
}

func (e *featureEnv) fails(what string, r response, want string) {
	e.t.Helper()
	if r.OK || !strings.Contains(r.Error, want) {
		e.t.Fatalf("%s: got %+v, want an error containing %q", what, r, want)
	}
}

func (e *featureEnv) protectedFor(what string, k ProtectorInodeKey, mask uint64) {
	e.t.Helper()
	got, ok := e.inodes.get(k)
	if !ok || got != mask {
		e.t.Fatalf("%s: inode %v has mask %b (present=%v), want %b", what, k, got, ok, mask)
	}
}

func (e *featureEnv) unprotected(what string, k ProtectorInodeKey) {
	e.t.Helper()
	if got, ok := e.inodes.get(k); ok {
		e.t.Fatalf("%s: inode %v still protected (mask %b)", what, k, got)
	}
}

func (e *featureEnv) persisted() *DB {
	db, err := loadDB(e.d.dbPath, false)
	if err != nil {
		e.t.Fatal(err)
	}
	return db
}

var recoveryKeyPat = regexp.MustCompile(`^[A-Z2-7]{4}(-[A-Z2-7]{4}){7}$`)

func TestDaemonFeaturesEndToEnd(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("checks that non-root callers are refused")
	}
	e := newFeatureEnv(t)
	vault := e.mkdir("home/parent/vault")
	file1 := e.mkfile("home/notes/secret1.txt")
	file2 := e.mkfile("home/notes/secret2.txt")
	vault2 := e.mkdir("home/vault2")
	vault3 := e.mkdir("home/vault3")
	vaultKey, file1Key, file2Key := e.key(vault), e.key(file1), e.key(file2)
	vault2Key, vault3Key := e.key(vault2), e.key(vault3)

	// fsprotect's own folders are locked to the daemon from the start; the
	// socket only allows connecting.
	e.protectedFor("db folder", e.key(e.d.dbDir), 0)
	e.protectedFor("socket", e.key(e.d.sockPath), accessWrite)

	// Feature 3 + 4: a user with a folder and a file; a recovery key, once.
	e.fails("useradd by non-root", e.d.dispatch(&unix.Ucred{Uid: 1000}, request{Op: "useradd"}), "needs root")
	r := e.ok("useradd", e.asRoot(request{Op: "useradd", User: "alice", Password: secret("alice-pass-1"), Paths: []string{vault, file1}}))
	key1 := r.RecoveryKey
	if !recoveryKeyPat.MatchString(key1) {
		t.Fatalf("recovery key %q", key1)
	}
	e.protectedFor("alice's folder", vaultKey, bitA)
	e.protectedFor("alice's file", file1Key, bitA)
	if raw, _ := os.ReadFile(e.d.dbPath); strings.Contains(string(raw), key1) || strings.Contains(string(raw), "alice-pass-1") {
		t.Fatal("db holds a plaintext secret")
	}

	// After auth, the login process gets alice's session (it unlocks her paths).
	e.fails("login with wrong password", e.asUser(request{Op: "login", User: "alice", Password: secret("nope-nope")}), "authentication failed")
	e.ok("login", e.asUser(request{Op: "login", User: "alice", Password: secret("alice-pass-1")}))
	if id, ok := e.sessions.get(uint32(os.Getpid())); !ok || id != 0 {
		t.Fatalf("no session for the login process: %v %v", id, ok)
	}

	// Feature 1: change your own password, current one first. No sudo needed.
	e.fails("passwd with wrong current", e.asUser(request{Op: "passwd", User: "alice", Password: secret("wrong-pass"), NewPassword: secret("alice-pass-2")}), "authentication failed")
	e.fails("passwd too short", e.asUser(request{Op: "passwd", User: "alice", Password: secret("alice-pass-1"), NewPassword: secret("short")}), "at least")
	e.ok("passwd", e.asUser(request{Op: "passwd", User: "alice", Password: secret("alice-pass-1"), NewPassword: secret("alice-pass-2")}))
	e.fails("login with old password", e.asUser(request{Op: "login", User: "alice", Password: secret("alice-pass-1")}), "authentication failed")
	e.ok("login with new password", e.asUser(request{Op: "login", User: "alice", Password: secret("alice-pass-2")}))

	// Feature 4: forgot the password; the recovery key resets it, once.
	e.fails("recover with wrong key", e.asUser(request{Op: "recover", User: "alice", RecoveryKey: secret("AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH"), NewPassword: secret("alice-pass-3")}), "authentication failed")
	r = e.ok("recover", e.asUser(request{Op: "recover", User: "alice", RecoveryKey: secret(strings.ToLower(key1)), NewPassword: secret("alice-pass-3")}))
	key2 := r.RecoveryKey
	if !recoveryKeyPat.MatchString(key2) || key2 == key1 {
		t.Fatalf("recover did not hand out a new key: %q", key2)
	}
	e.fails("reusing a recovery key", e.asUser(request{Op: "recover", User: "alice", RecoveryKey: secret(key1), NewPassword: secret("alice-pass-4")}), "authentication failed")
	e.ok("login after recovery", e.asUser(request{Op: "login", User: "alice", Password: secret("alice-pass-3")}))
	if !checkPassword(e.persisted().find("alice"), secret("alice-pass-3")) {
		t.Fatal("new password not saved")
	}
	pw := "alice-pass-3"

	// Feature 2 + 3: add, update and remove folders and files (password needed).
	e.fails("addpath with wrong password", e.asRoot(request{Op: "addpath", User: "alice", Password: secret("wrong-pass"), Paths: []string{vault2}}), "authentication failed")
	e.unprotected("after refused addpath", vault2Key)
	e.ok("addpath folder", e.asRoot(request{Op: "addpath", User: "alice", Password: secret(pw), Paths: []string{vault2}}))
	e.protectedFor("added folder", vault2Key, bitA)
	e.ok("addpath file", e.asRoot(request{Op: "addpath", User: "alice", Password: secret(pw), Paths: []string{file2}}))
	e.protectedFor("added file", file2Key, bitA)
	e.ok("updatepath", e.asRoot(request{Op: "updatepath", User: "alice", Password: secret(pw), OldPath: vault2, NewPath: vault3}))
	e.unprotected("replaced folder", vault2Key)
	e.protectedFor("replacement folder", vault3Key, bitA)
	e.ok("rmpath", e.asRoot(request{Op: "rmpath", User: "alice", Password: secret(pw), Paths: []string{file1}}))
	e.unprotected("removed file", file1Key)
	if got := e.persisted().find("alice").Paths; strings.Join(got, ",") != strings.Join([]string{vault, vault3, file2}, ",") {
		t.Fatalf("saved paths %v", got)
	}
	e.fails("addpath of fsprotect's own folder", e.asRoot(request{Op: "addpath", User: "alice", Password: secret(pw), Paths: []string{e.d.dbDir}}), "belongs to fsprotect")

	// Root can't lift protection by moving a parent folder and reloading.
	if err := os.Rename(filepath.Join(e.base, "home/parent"), filepath.Join(e.base, "home/moved")); err != nil {
		t.Fatal(err)
	}
	e.ok("reload", e.asRoot(request{Op: "reload"}))
	e.protectedFor("moved folder after reload", vaultKey, bitA)

	// Nor by making a user of his own on alice's paths.
	e.fails("useradd on alice's folder", e.asRoot(request{Op: "useradd", User: "bob", Password: secret("bob-pass-1"), Paths: []string{vault3}}), "already protected")
	// Nor on a folder holding a hard link to one of her files: claiming it
	// would let a later rmpath or userdel of bob release alice's file.
	linkDir := e.mkdir("home/links")
	if err := os.Link(file2, filepath.Join(linkDir, "copy.txt")); err != nil {
		t.Fatal(err)
	}
	e.fails("useradd on a folder with alice's file", e.asRoot(request{Op: "useradd", User: "bob", Password: secret("bob-pass-1"), Paths: []string{linkDir}}), "already protected")
	e.protectedFor("alice's file hard-linked elsewhere", file2Key, bitA)
	bobDir := e.mkdir("home/bob")
	e.ok("useradd bob", e.asRoot(request{Op: "useradd", User: "bob", Password: secret("bob-pass-1"), Paths: []string{bobDir}}))

	// Stopping needs every user's password.
	e.fails("stop with one password", e.asRoot(request{Op: "stop", Creds: []credential{{"alice", secret(pw)}}}), "missing bob")
	e.fails("stop with a wrong password", e.asRoot(request{Op: "stop", Creds: []credential{{"alice", secret(pw)}, {"bob", secret("wrong-pass")}}}), "authentication failed")
	e.ok("stop", e.asRoot(request{Op: "stop", Creds: []credential{{"alice", secret(pw)}, {"bob", secret("bob-pass-1")}}}))
}

// A user whose every path was deleted must not keep the daemon from starting
// (at boot, say); it starts, warns, and still locks its own files.
func TestStartWithEveryPathDeleted(t *testing.T) {
	e := newFeatureEnv(t)
	gone := filepath.Join(e.base, "deleted-vault")
	db := &DB{Version: 1, Users: []*User{{ID: 0, Name: "test1", Paths: []string{gone}}}}

	buf := captureLog(t)
	e.d.derived = nil // as on a fresh start
	e.d.changeMu.Lock()
	err := e.d.applyRules(db, nil, 0)
	e.d.changeMu.Unlock()
	if err != nil {
		t.Fatalf("start failed: %v", err)
	}
	e.protectedFor("db folder", e.key(e.d.dbDir), 0)
	for _, want := range []string{"none of the 1 configured path(s) exist", "sudo fsprotect rmpath -user test1 -path " + gone} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, buf)
		}
	}
}

// -allow: what everyone outside the owner's session may do at a path.
func TestDaemonAccessFlag(t *testing.T) {
	e := newFeatureEnv(t)
	docs := e.mkdir("home/docs")
	docs2 := e.mkdir("home/docs2")
	docsKey, docs2Key := e.key(docs), e.key(docs2)
	const pw = "carol-pass-1"

	e.fails("useradd with bad access", e.asRoot(request{Op: "useradd", User: "carol", Password: secret(pw), Paths: []string{docs}, Access: "chmod"}), "unknown access")
	r := e.ok("useradd -allow read", e.asRoot(request{Op: "useradd", User: "carol", Password: secret(pw), Paths: []string{docs}, Access: "read"}))
	if r.Users[0].Access[docs] != "read" {
		t.Fatalf("useradd reply access = %v", r.Users[0].Access)
	}
	e.protectedFor("read-only folder", docsKey, bitA|accessRead)

	// Changing access is the owner's: a wrong password changes nothing.
	e.fails("addpath -allow with wrong password", e.asRoot(request{Op: "addpath", User: "carol", Password: secret("wrong-pass"), Paths: []string{docs}, Access: "read,write"}), "authentication failed")
	e.protectedFor("after refused change", docsKey, bitA|accessRead)

	e.ok("addpath -allow read,write", e.asRoot(request{Op: "addpath", User: "carol", Password: secret(pw), Paths: []string{docs}, Access: "read,write"}))
	e.protectedFor("widened", docsKey, bitA|accessRead|accessWrite)
	e.ok("addpath -allow create,delete", e.asRoot(request{Op: "addpath", User: "carol", Password: secret(pw), Paths: []string{docs}, Access: "create,delete"}))
	e.protectedFor("create,delete", docsKey, bitA|accessCreate|accessDelete)
	e.ok("addpath -allow all", e.asRoot(request{Op: "addpath", User: "carol", Password: secret(pw), Paths: []string{docs}, Access: "all"}))
	e.protectedFor("all", docsKey, bitA|accessRead|accessWrite|accessCreate|accessDelete)
	e.ok("addpath -allow none", e.asRoot(request{Op: "addpath", User: "carol", Password: secret(pw), Paths: []string{docs}, Access: "none"}))
	e.protectedFor("locked again", docsKey, bitA)
	e.ok("addpath -allow read", e.asRoot(request{Op: "addpath", User: "carol", Password: secret(pw), Paths: []string{docs}, Access: "read"}))

	// A replaced path keeps its access; reload changes nothing.
	e.ok("updatepath", e.asRoot(request{Op: "updatepath", User: "carol", Password: secret(pw), OldPath: docs, NewPath: docs2}))
	e.unprotected("replaced folder", docsKey)
	e.protectedFor("replacement keeps read", docs2Key, bitA|accessRead)
	e.ok("reload", e.asRoot(request{Op: "reload"}))
	e.protectedFor("after reload", docs2Key, bitA|accessRead)

	if got := e.persisted().find("carol").Access; len(got) != 1 || got[docs2] != "read" {
		t.Fatalf("saved access %v", got)
	}
	if u := e.asRoot(request{Op: "users"}).Users; len(u) != 1 || u[0].Access[docs2] != "read" {
		t.Fatalf("users reply %+v", u)
	}
}

// -allow lives in the db, so a restarted daemon (after a reboot, say) puts it
// back: a fresh daemon with empty maps, started from the saved file, ends up
// with the same masks.
func TestAccessSurvivesRestart(t *testing.T) {
	e := newFeatureEnv(t)
	docs := e.mkdir("home/docs")
	vault := e.mkdir("home/vault")
	e.ok("useradd -allow read", e.asRoot(request{Op: "useradd", User: "carol", Password: secret("carol-pass-1"), Paths: []string{docs}, Access: "read"}))
	e.ok("addpath (locked)", e.asRoot(request{Op: "addpath", User: "carol", Password: secret("carol-pass-1"), Paths: []string{vault}}))

	db, err := loadDB(e.d.dbPath, false) // what start-up reads
	if err != nil {
		t.Fatal(err)
	}
	inodes := newMem[ProtectorInodeKey, uint64]()
	restarted := &daemon{
		dbPath: e.d.dbPath, dbDir: e.d.dbDir, pinDir: e.d.pinDir, sockPath: e.d.sockPath,
		db: db, stopped: make(chan struct{}),
		maps: daemonMaps{inodes: inodes, sessions: newMem[uint32, uint32](),
			devs: newMem[uint64, uint8](), raw: newMem[uint32, uint8]()},
	}
	restarted.changeMu.Lock()
	err = restarted.applyRules(restarted.snapshot(), nil, 0)
	restarted.changeMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]uint64{docs: bitA | accessRead, vault: bitA} {
		if got, ok := inodes.get(e.key(path)); !ok || got != want {
			t.Errorf("after restart %s has mask %b (present=%v), want %b", path, got, ok, want)
		}
	}
}

// userdel: the user, its paths, access, sessions and hook-recorded entries
// all go, and its id isn't handed out again while the daemon runs.
func TestDaemonUserdel(t *testing.T) {
	e := newFeatureEnv(t)
	docs := e.mkdir("home/docs")
	file := e.mkfile("home/notes/key.txt")
	keep := e.mkdir("home/bobs")
	docsKey, fileKey, keepKey := e.key(docs), e.key(file), e.key(keep)
	e.ok("useradd alice", e.asRoot(request{Op: "useradd", User: "alice", Password: secret("alice-pass-1"), Paths: []string{docs, file}, Access: "read"}))
	e.ok("useradd bob", e.asRoot(request{Op: "useradd", User: "bob", Password: secret("bob-pass-1"), Paths: []string{keep}}))

	// What the hooks would record for a hard link made in alice's session,
	// and a process logged in as alice.
	outside := ProtectorInodeKey{Dev: docsKey.Dev, Ino: 999999}
	e.inodes.Put(outside, bitA|accessRead)
	e.sessions.Put(4242, 0)

	e.fails("userdel with wrong password", e.asRoot(request{Op: "userdel", User: "alice", Password: secret("wrong-pass")}), "authentication failed")
	e.protectedFor("after refused userdel", docsKey, bitA|accessRead)
	e.fails("userdel by non-root", e.d.dispatch(&unix.Ucred{Uid: 1000}, request{Op: "userdel"}), "needs root")

	r := e.ok("userdel", e.asRoot(request{Op: "userdel", User: "alice", Password: secret("alice-pass-1")}))
	if len(r.Users) != 1 || len(r.Users[0].Paths) != 2 {
		t.Fatalf("userdel reply %+v", r.Users)
	}
	e.unprotected("alice's folder", docsKey)
	e.unprotected("alice's file", fileKey)
	e.unprotected("hook-recorded entry", outside)
	e.protectedFor("bob's folder", keepKey, bitB)
	if _, ok := e.sessions.get(4242); ok {
		t.Fatal("alice's session survived")
	}
	db := e.persisted()
	if db.find("alice") != nil || db.find("bob") == nil {
		t.Fatalf("saved users %+v", db.list())
	}
	if raw, _ := os.ReadFile(e.d.dbPath); strings.Contains(string(raw), "alice") || strings.Contains(string(raw), docs) {
		t.Fatal("db still mentions alice or her paths")
	}

	// A new user doesn't get alice's id while this daemon runs.
	r = e.ok("useradd carol", e.asRoot(request{Op: "useradd", User: "carol", Password: secret("carol-pass-1"), Paths: []string{docs}}))
	if r.Users[0].ID == 0 {
		t.Fatal("carol got deleted alice's id")
	}
	// Stopping now needs only the users left.
	e.ok("stop", e.asRoot(request{Op: "stop", Creds: []credential{{"bob", secret("bob-pass-1")}, {"carol", secret("carol-pass-1")}}}))
}

// failingStore fails the nth Put (once), like a full BPF map would.
type failingStore[K comparable, V any] struct {
	store[K, V]
	puts, failAt int
}

func (s *failingStore[K, V]) Put(k K, v V) error {
	if s.puts++; s.puts == s.failAt {
		return errors.New("injected: map full")
	}
	return s.store.Put(k, v)
}

// A change whose map update fails half-way leaves the rules as they were:
// the half that went in is taken back out.
func TestUpdateRollsBackPartialRuleChange(t *testing.T) {
	e := newFeatureEnv(t)
	a, b := e.mkdir("home/a"), e.mkdir("home/b")
	e.ok("useradd", e.asRoot(request{Op: "useradd", User: "alice", Password: secret("alice-pass-1"), Paths: []string{a, b}, Access: "read"}))
	ka, kb := e.key(a), e.key(b)

	// Widening both paths takes two puts; the second fails.
	e.d.maps.inodes = &failingStore[ProtectorInodeKey, uint64]{store: e.inodes, failAt: 2}
	e.fails("widen with a full map", e.asRoot(request{Op: "addpath", User: "alice", Password: secret("alice-pass-1"), Paths: []string{a, b}, Access: "read,write"}), "injected")

	e.protectedFor("a after rollback", ka, bitA|accessRead)
	e.protectedFor("b after rollback", kb, bitA|accessRead)
	if got := e.persisted().find("alice").Access[a]; got != "read" {
		t.Fatalf("saved access %q, want read", got)
	}
}

func TestUIDBindingAndDeduplication(t *testing.T) {
	e := newFeatureEnv(t)
	dirA := e.mkdir("home/uA")
	dirB := e.mkdir("home/uB")
	dirExtra := e.mkdir("home/uExtra")
	uidA, uidB, uidC := uint32(1000), uint32(1001), uint32(1002)

	// useradd with UID binds the Linux UID and blocks another user from claiming it.
	r := e.ok("useradd uid 1000", e.asRoot(request{
		Op: "useradd", User: "vinodb", UID: &uidA, Password: secret("user-pass-1"), Paths: []string{dirA},
	}))
	if r.Users[0].UID == nil || *r.Users[0].UID != uidA {
		t.Fatalf("useradd UID = %v, want %d", r.Users[0].UID, uidA)
	}
	e.fails("duplicate uid binding", e.asRoot(request{
		Op: "useradd", User: "other", UID: &uidA, Password: secret("other-pass-1"), Paths: []string{dirB},
	}), "already bound to user")
	e.fails("invalid uid", e.asRoot(request{
		Op: "useradd", User: "baduid", UID: ptrUID(invalidUID), Password: secret("other-pass-1"), Paths: []string{dirB},
	}), "invalid linux uid")

	// Wrong password from another UID gives generic auth failure (no UID oracle leak).
	pid := int32(os.Getpid())
	e.fails("wrong password from other uid",
		e.d.dispatch(&unix.Ucred{Pid: pid, Uid: uidB}, request{Op: "login", User: "vinodb", Password: secret("wrong-pass")}),
		"authentication failed")

	// Right password from wrong UID (including root uid 0) is refused without creating a session.
	e.fails("login from uid 1001",
		e.d.dispatch(&unix.Ucred{Pid: pid, Uid: uidB}, request{Op: "login", User: "vinodb", Password: secret("user-pass-1")}),
		"belongs to linux uid 1000")
	if _, ok := e.sessions.get(uint32(pid)); ok {
		t.Fatal("mismatched uid created a session")
	}
	e.fails("login from root uid 0",
		e.d.dispatch(&unix.Ucred{Pid: pid, Uid: 0}, request{Op: "login", User: "vinodb", Password: secret("user-pass-1")}),
		"belongs to linux uid 1000")

	// Matching UID + PID unlocks the session.
	e.ok("login from bound uid",
		e.d.dispatch(&unix.Ucred{Pid: pid, Uid: uidA}, request{Op: "login", User: "vinodb", Password: secret("user-pass-1")}))
	if id, ok := e.sessions.get(uint32(pid)); !ok || id != 0 {
		t.Fatalf("session = (%d, %v), want (0, true)", id, ok)
	}

	// Upsert (addpath) on an existing unbound user can bind a UID, and rejects switching to another UID.
	e.ok("useradd unbound legacy", e.asRoot(request{
		Op: "useradd", User: "legacy", Password: secret("legacy-pass-1"), Paths: []string{dirB},
	}))
	e.ok("addpath binds uid", e.asRoot(request{
		Op: "addpath", User: "legacy", UID: &uidB, Password: secret("legacy-pass-1"), Paths: []string{dirExtra}, Access: "read",
	}))
	if got := e.persisted().find("legacy").UID; got == nil || *got != uidB {
		t.Fatalf("legacy UID after addpath = %v, want %d", got, uidB)
	}
	e.fails("addpath refuses changing bound uid", e.asRoot(request{
		Op: "addpath", User: "legacy", UID: &uidC, Password: secret("legacy-pass-1"), Paths: []string{dirExtra},
	}), "bound to linux uid 1001")
	e.fails("addpath refuses claiming another user's uid", e.asRoot(request{
		Op: "addpath", User: "legacy", UID: &uidA, Password: secret("legacy-pass-1"), Paths: []string{dirExtra},
	}), "already bound to user")

	// loadDB rejects duplicate UIDs on disk.
	db := e.persisted()
	db.Users[1].UID = &uidA
	if err := db.save(e.d.dbPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDB(e.d.dbPath, false); err == nil || !strings.Contains(err.Error(), "appears twice") {
		t.Fatalf("loadDB with duplicate UID got err=%v", err)
	}
}

func ptrUID(v uint32) *uint32 { return &v }

func TestAllAppsUIDUnlockAndLogout(t *testing.T) {
	e := newFeatureEnv(t)
	dirA := e.mkdir("home/allA")
	dirB := e.mkdir("home/allB")
	uid := uint32(1000)
	pid := int32(os.Getpid())

	e.ok("useradd vinodb", e.asRoot(request{
		Op: "useradd", User: "vinodb", UID: &uid, Password: secret("user-pass-1"), Paths: []string{dirA},
	}))
	e.ok("useradd shared", e.asRoot(request{
		Op: "useradd", User: "shared", Password: secret("shared-pass-1"), Paths: []string{dirB},
	}))

	// Wrong UID (including root) cannot unlock a UID-bound user with -all-apps.
	e.fails("all-apps login from root",
		e.d.dispatch(&unix.Ucred{Pid: pid, Uid: 0}, request{Op: "login", User: "vinodb", Password: secret("user-pass-1"), AllApps: true}),
		"belongs to linux uid 1000")
	if _, ok := e.unlockedUIDs.get(0); ok {
		t.Fatal("root got unlocked_uids entry")
	}

	// Matching UID unlocks in unlockedUIDs (not sessions).
	e.ok("all-apps login vinodb",
		e.d.dispatch(&unix.Ucred{Pid: pid, Uid: uid}, request{Op: "login", User: "vinodb", Password: secret("user-pass-1"), AllApps: true}))
	if mask, ok := e.unlockedUIDs.get(uid); !ok || mask != (1<<0) {
		t.Fatalf("unlockedUIDs[%d] = (%b, %v), want (%b, true)", uid, mask, ok, 1<<0)
	}
	if _, ok := e.sessions.get(uint32(pid)); ok {
		t.Fatal("all-apps login should not insert per-PID session")
	}

	// Unlocking a second user under the same UID ORs its bit in.
	e.ok("all-apps login shared",
		e.d.dispatch(&unix.Ucred{Pid: pid, Uid: uid}, request{Op: "login", User: "shared", Password: secret("shared-pass-1"), AllApps: true}))
	if mask, ok := e.unlockedUIDs.get(uid); !ok || mask != ((1<<0)|(1<<1)) {
		t.Fatalf("unlockedUIDs[%d] = (%b, %v), want (%b, true)", uid, mask, ok, (1<<0)|(1<<1))
	}

	// Logging out one user clears only its bit.
	e.ok("logout vinodb",
		e.d.dispatch(&unix.Ucred{Pid: pid, Uid: uid}, request{Op: "logout", User: "vinodb"}))
	if mask, ok := e.unlockedUIDs.get(uid); !ok || mask != (1<<1) {
		t.Fatalf("after logout vinodb unlockedUIDs[%d] = (%b, %v), want (%b, true)", uid, mask, ok, 1<<1)
	}

	// Re-unlock vinodb, then delete shared -> shared's bit is retired while vinodb stays unlocked.
	e.ok("re-login vinodb",
		e.d.dispatch(&unix.Ucred{Pid: pid, Uid: uid}, request{Op: "login", User: "vinodb", Password: secret("user-pass-1"), AllApps: true}))
	e.ok("userdel shared", e.asRoot(request{Op: "userdel", User: "shared", Password: secret("shared-pass-1")}))
	if mask, ok := e.unlockedUIDs.get(uid); !ok || mask != (1<<0) {
		t.Fatalf("after userdel shared unlockedUIDs[%d] = (%b, %v), want (%b, true)", uid, mask, ok, 1<<0)
	}

	// Full logout clears the UID entry.
	e.ok("logout all", e.d.dispatch(&unix.Ucred{Pid: pid, Uid: uid}, request{Op: "logout"}))
	if _, ok := e.unlockedUIDs.get(uid); ok {
		t.Fatal("unlockedUIDs entry survived logout")
	}

	// Lookup errors on unlockedUIDs must fail loudly rather than overwriting existing bits.
	e.unlockedUIDs.Put(uid, 1<<0)
	e.d.maps.unlockedUIDs = &failingLookupStore[uint32, uint64]{store: e.unlockedUIDs}
	e.fails("all-apps login on lookup error",
		e.d.dispatch(&unix.Ucred{Pid: pid, Uid: uid}, request{Op: "login", User: "vinodb", Password: secret("user-pass-1"), AllApps: true}),
		"could not enable all-apps unlock")
	e.fails("logout on lookup error",
		e.d.dispatch(&unix.Ucred{Pid: pid, Uid: uid}, request{Op: "logout"}),
		"could not lock all-apps unlock")
	if mask, ok := e.unlockedUIDs.get(uid); !ok || mask != (1<<0) {
		t.Fatalf("lookup error modified unlockedUIDs[%d] = (%b, %v), want (%b, true)", uid, mask, ok, 1<<0)
	}
}

type failingLookupStore[K comparable, V any] struct {
	store[K, V]
}

func (s *failingLookupStore[K, V]) Lookup(K) (V, bool, error) {
	var zero V
	return zero, false, errors.New("injected: lookup failed")
}

func TestPerPathAppAllowlist(t *testing.T) {
	e := newFeatureEnv(t)
	cfgDir := e.mkdir("etc/nginx")
	cfgDir2 := e.mkdir("etc/nginx2")
	app1 := e.mkfile("bin/nginx")
	app2 := e.mkfile("bin/nano")
	cfgKey := e.key(cfgDir)
	cfg2Key := e.key(cfgDir2)
	app1Key := e.key(app1)
	app2Key := e.key(app2)

	e.fails("useradd missing app", e.asRoot(request{
		Op: "useradd", User: "svc", Password: secret("svc-pass-1"),
		Paths: []string{cfgDir}, Access: "read", Apps: []string{filepath.Join(e.base, "no-such-bin")},
	}), "no such file or directory")

	r := e.ok("useradd with apps", e.asRoot(request{
		Op: "useradd", User: "svc", Password: secret("svc-pass-1"),
		Paths: []string{cfgDir}, Access: "read", Apps: []string{app1, app2},
	}))
	if len(r.Users[0].Apps[cfgDir]) != 2 {
		t.Fatalf("useradd Apps = %v, want 2 entries", r.Users[0].Apps)
	}
	if _, ok := e.appRestricted.get(cfgKey); !ok {
		t.Fatal("cfgDir not marked app-restricted")
	}
	if _, ok := e.appRules.get(ProtectorAppRuleKey{Target: cfgKey, Exe: app1Key}); !ok {
		t.Fatal("missing app1 rule")
	}
	if _, ok := e.appRules.get(ProtectorAppRuleKey{Target: cfgKey, Exe: app2Key}); !ok {
		t.Fatal("missing app2 rule")
	}

	e.fails("addpath apps wrong pw", e.asRoot(request{
		Op: "addpath", User: "svc", Password: secret("wrong-pw"),
		Paths: []string{cfgDir}, ClearApps: true,
	}), "authentication failed")
	if _, ok := e.appRestricted.get(cfgKey); !ok {
		t.Fatal("app restriction lost after failed auth")
	}

	e.ok("updatepath keeps apps", e.asRoot(request{
		Op: "updatepath", User: "svc", Password: secret("svc-pass-1"),
		OldPath: cfgDir, NewPath: cfgDir2,
	}))
	if _, ok := e.appRestricted.get(cfgKey); ok {
		t.Fatal("old cfgDir stayed app-restricted")
	}
	if _, ok := e.appRestricted.get(cfg2Key); !ok {
		t.Fatal("new cfgDir2 not marked app-restricted")
	}
	if _, ok := e.appRules.get(ProtectorAppRuleKey{Target: cfg2Key, Exe: app1Key}); !ok {
		t.Fatal("new cfgDir2 missing app1 rule")
	}

	e.ok("narrow to app1", e.asRoot(request{
		Op: "addpath", User: "svc", Password: secret("svc-pass-1"),
		Paths: []string{cfgDir2}, Apps: []string{app1},
	}))
	if _, ok := e.appRules.get(ProtectorAppRuleKey{Target: cfg2Key, Exe: app2Key}); ok {
		t.Fatal("app2 rule survived narrowing")
	}

	e.ok("clear apps", e.asRoot(request{
		Op: "addpath", User: "svc", Password: secret("svc-pass-1"),
		Paths: []string{cfgDir2}, ClearApps: true,
	}))
	if _, ok := e.appRestricted.get(cfg2Key); ok {
		t.Fatal("cfgDir2 still restricted after ClearApps")
	}
	if ents, _ := e.appRules.Entries(); len(ents) != 0 {
		t.Fatalf("stale appRules left: %v", ents)
	}
}

func TestPerPathUserAllowlist(t *testing.T) {
	e := newFeatureEnv(t)
	cfgDir := e.mkdir("etc/app")
	cfgDir2 := e.mkdir("etc/app2")
	cfgKey := e.key(cfgDir)
	cfg2Key := e.key(cfgDir2)

	e.fails("useradd bad user", e.asRoot(request{
		Op: "useradd", User: "svc", Password: secret("svc-pass-1"),
		Paths: []string{cfgDir}, Access: "read", AllowUsers: []string{"no-such-linux-user-xyz"},
	}), "not found")

	r := e.ok("useradd with allow-users", e.asRoot(request{
		Op: "useradd", User: "svc", Password: secret("svc-pass-1"),
		Paths: []string{cfgDir}, Access: "read", AllowUsers: []string{"33", "1000"},
	}))
	if len(r.Users[0].AllowUsers[cfgDir]) != 2 {
		t.Fatalf("useradd AllowUsers = %v, want 2 entries", r.Users[0].AllowUsers)
	}
	if _, ok := e.userRestricted.get(cfgKey); !ok {
		t.Fatal("cfgDir not marked user-restricted")
	}
	if _, ok := e.userRules.get(ProtectorUserRuleKey{Target: cfgKey, Uid: 33}); !ok {
		t.Fatal("missing uid 33 rule")
	}
	if _, ok := e.userRules.get(ProtectorUserRuleKey{Target: cfgKey, Uid: 1000}); !ok {
		t.Fatal("missing uid 1000 rule")
	}

	e.ok("updatepath keeps allow-users", e.asRoot(request{
		Op: "updatepath", User: "svc", Password: secret("svc-pass-1"),
		OldPath: cfgDir, NewPath: cfgDir2,
	}))
	if _, ok := e.userRestricted.get(cfgKey); ok {
		t.Fatal("old cfgDir stayed user-restricted")
	}
	if _, ok := e.userRules.get(ProtectorUserRuleKey{Target: cfg2Key, Uid: 33}); !ok {
		t.Fatal("new cfgDir2 missing uid 33 rule")
	}

	e.ok("narrow allow-users", e.asRoot(request{
		Op: "addpath", User: "svc", Password: secret("svc-pass-1"),
		Paths: []string{cfgDir2}, AllowUsers: []string{"33"},
	}))
	if _, ok := e.userRules.get(ProtectorUserRuleKey{Target: cfg2Key, Uid: 1000}); ok {
		t.Fatal("uid 1000 survived narrowing")
	}

	e.ok("clear allow-users", e.asRoot(request{
		Op: "addpath", User: "svc", Password: secret("svc-pass-1"),
		Paths: []string{cfgDir2}, ClearUsers: true,
	}))
	if _, ok := e.userRestricted.get(cfg2Key); ok {
		t.Fatal("cfgDir2 still user-restricted after ClearUsers")
	}
	if ents, _ := e.userRules.Entries(); len(ents) != 0 {
		t.Fatalf("stale userRules left: %v", ents)
	}
}
