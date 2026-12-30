package main

// Regression tests for the security audit's findings that can be shown
// without loading the eBPF programs: each is the attack, and what now stops it.

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

// Every program in the eBPF object is attached by the daemon, and nothing
// else is: a program left out of hooks() would be loaded but never run.
func TestHooksCoverEveryProgram(t *testing.T) {
	var listed []string
	for _, h := range (&daemon{}).hooks() {
		listed = append(listed, h.name)
	}
	var progs []string
	for _, p := range loadSpec(t).Programs {
		progs = append(progs, p.AttachTo)
	}
	slices.Sort(listed)
	slices.Sort(progs)
	if !slices.Equal(listed, progs) {
		t.Fatalf("daemon attaches %v,\nthe object has %v", listed, progs)
	}
}

// aliceWithLinkOut: alice protects docs; in her session she hard-links a
// file out to pub and removes the inside name. guard_link recorded the inode
// with alice's bit; no root lists it.
func aliceWithLinkOut(t *testing.T) (*featureEnv, string, ProtectorInodeKey) {
	e := newFeatureEnv(t)
	docs := e.mkdir("home/alice/docs")
	inside := e.mkfile("home/alice/docs/f")
	pub := e.mkdir("home/alice/pub")
	e.ok("useradd alice", e.asRoot(request{Op: "useradd", User: "alice", Password: secret("alice-pass-1"), Paths: []string{docs}}))
	out := filepath.Join(pub, "f2")
	if err := os.Link(inside, out); err != nil {
		t.Fatal(err)
	}
	k := e.key(out)
	e.inodes.Put(k, bitA) // what guard_link's protect_inode stores
	if err := os.Remove(inside); err != nil {
		t.Fatal(err)
	}
	return e, out, k
}

// Finding 7: root claimed alice's hard-linked file for a new user, then
// deleted that user (protection gone) or gave it -allow read,write.
func TestClaimOfProtectedInodeRefused(t *testing.T) {
	e, out, k := aliceWithLinkOut(t)
	e.fails("useradd evil on alice's linked file", e.asRoot(request{Op: "useradd", User: "evil", Password: secret("evil-pass-1"), Paths: []string{out}}), "already protected")
	e.protectedFor("alice's linked file", k, bitA)

	// The same through addpath of an existing user.
	other := e.mkdir("home/bob")
	e.ok("useradd bob", e.asRoot(request{Op: "useradd", User: "bob", Password: secret("bob-pass-1"), Paths: []string{other}}))
	e.fails("addpath bob, the file", e.asRoot(request{Op: "addpath", User: "bob", Password: secret("bob-pass-1"), Paths: []string{out}, Access: "read,write"}), "already protected")
	e.protectedFor("alice's linked file", k, bitA)
	if db := e.persisted(); db.find("evil") != nil || len(db.find("bob").Paths) != 1 {
		t.Fatalf("refused changes were saved: %+v", db.list())
	}

	// The folder holding it (with one link left, the scan doesn't list the
	// file) may be claimed: the file's entry isn't bob's to release, so it
	// keeps alice's bit (locked for both while nested) and outlives bob's
	// claim.
	pub := filepath.Dir(out)
	e.ok("addpath bob, its folder", e.asRoot(request{Op: "addpath", User: "bob", Password: secret("bob-pass-1"), Paths: []string{pub}}))
	e.ok("rmpath bob, its folder", e.asRoot(request{Op: "rmpath", User: "bob", Password: secret("bob-pass-1"), Paths: []string{pub}}))
	e.protectedFor("alice's linked file after bob's claim and release", k, bitA)
}

// Finding 8: a hard link to the db made while the daemon was down let root
// edit the hashes, and reload took them.
func TestReloadIgnoresDBFileAndLocksItsLinks(t *testing.T) {
	e := newFeatureEnv(t)
	docs := e.mkdir("home/alice/docs")
	e.ok("useradd alice", e.asRoot(request{Op: "useradd", User: "alice", Password: secret("alice-pass-1"), Paths: []string{docs}}))

	side := filepath.Join(e.base, "db-link")
	if err := os.Link(e.d.dbPath, side); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(side, []byte(`{"version":1,"users":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	e.ok("reload", e.asRoot(request{Op: "reload"}))
	if e.d.snapshot().find("alice") == nil {
		t.Fatal("reload took the users from the file changed behind the daemon's back")
	}
	// The rescan finds the db's second name and locks it (mask 0).
	e.protectedFor("db file with another hard link", e.key(side), 0)
	e.fails("stop without alice", e.asRoot(request{Op: "stop"}), "missing alice")
}

// Finding 10: the session went to the caller's PID even when the caller had
// exited, so the next process with that PID would get it.
func TestLoginRefusedForExitedProcess(t *testing.T) {
	e := newFeatureEnv(t)
	docs := e.mkdir("home/alice/docs")
	e.ok("useradd alice", e.asRoot(request{Op: "useradd", User: "alice", Password: secret("alice-pass-1"), Paths: []string{docs}}))

	cmd := exec.Command("true")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	// Wait for the exit without reaping: a zombie still owns its PID, the
	// state in which a pidfd can still be opened.
	var info unix.Siginfo
	if err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil); err != nil {
		t.Fatal(err)
	}
	r := e.d.dispatch(&unix.Ucred{Pid: int32(pid), Uid: 1000}, request{Op: "login", User: "alice", Password: secret("alice-pass-1")})
	cmd.Wait()
	if r.OK || !strings.Contains(r.Error, "exited") {
		t.Fatalf("login for an exited process: %+v", r)
	}
	if _, ok := e.sessions.get(uint32(pid)); ok {
		t.Fatal("the exited process's PID kept a session")
	}

	// Once reaped, the PID can't even be held.
	r = e.d.dispatch(&unix.Ucred{Pid: int32(pid), Uid: 1000}, request{Op: "login", User: "alice", Password: secret("alice-pass-1")})
	if r.OK || !strings.Contains(r.Error, "gone") {
		t.Fatalf("login for a reaped process: %+v", r)
	}
}

// Finding 13: a tracer attached before the login keeps control of the
// process after it gets the session.
func TestLoginRefusedForTracedProcess(t *testing.T) {
	e := newFeatureEnv(t)
	docs := e.mkdir("home/alice/docs")
	e.ok("useradd alice", e.asRoot(request{Op: "useradd", User: "alice", Password: secret("alice-pass-1"), Paths: []string{docs}}))

	cmd := exec.Command("sleep", "30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true} // traced by this test process
	if err := cmd.Start(); err != nil {
		t.Skipf("can't start a traced process here: %v", err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()

	r := e.d.dispatch(&unix.Ucred{Pid: int32(cmd.Process.Pid), Uid: 1000}, request{Op: "login", User: "alice", Password: secret("alice-pass-1")})
	if r.OK || !strings.Contains(r.Error, "traced") {
		t.Fatalf("login for a traced process: %+v", r)
	}
	if _, ok := e.sessions.get(uint32(cmd.Process.Pid)); ok {
		t.Fatal("the traced process kept its session")
	}
}

// Finding 19: two recovers with one key, at once, both succeeded.
func TestRecoveryKeyWorksOnceUnderRace(t *testing.T) {
	e := newFeatureEnv(t)
	docs := e.mkdir("home/alice/docs")
	key := e.ok("useradd alice", e.asRoot(request{Op: "useradd", User: "alice", Password: secret("alice-pass-1"), Paths: []string{docs}})).RecoveryKey

	var wg sync.WaitGroup
	results := make([]response, 2)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Different uids, so the checks aren't serialized by uid.
			results[i] = e.d.dispatch(&unix.Ucred{Pid: int32(os.Getpid()), Uid: uint32(2000 + i)},
				request{Op: "recover", User: "alice", RecoveryKey: secret(key), NewPassword: secret("new-pass-" + string(rune('a'+i)))})
		}()
	}
	wg.Wait()
	ok := 0
	for _, r := range results {
		if r.OK {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("%d recovers succeeded with one key: %+v", ok, results)
	}
}

// Anyone may connect to the daemon's socket (unix_stream_connect needs write
// access), but its dir, db and pins allow nothing.
func TestOwnRootsMasks(t *testing.T) {
	e := newFeatureEnv(t)
	e.protectedFor("socket", e.key(e.d.sockPath), accessWrite)
	e.protectedFor("db folder", e.key(e.d.dbDir), 0)
	e.protectedFor("pin folder", e.key(e.d.pinDir), 0)
}

// guard_bpf gets the BTF ids of security_bpf and bpf_lsm_bpf, as the kernel
// numbers them.
func TestBTFIDConsts(t *testing.T) {
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		t.Skipf("no kernel BTF: %v", err)
	}
	r := checkKernel(loadSpec(t))
	if r.err() != nil {
		t.Skipf("kernel can't run fsprotect: %v", r.err())
	}
	for name, fn := range btfIDConsts {
		id := r.args[name]
		if id == 0 {
			t.Fatalf("%s not set", name)
		}
		typ, err := kernel.TypeByID(btf.TypeID(id))
		if err != nil || typ.TypeName() != fn {
			t.Fatalf("%s = %d, which is %v (%v), want %s", name, id, typ, err, fn)
		}
	}
}

func TestSessionEnv(t *testing.T) {
	got := sessionEnv([]string{"PATH=/bin", "LD_PRELOAD=/tmp/evil.so", "LD_AUDIT=x", "FSPROTECT_USER=old", "LD_LIBRARY_PATH=/opt"}, "alice")
	want := []string{"PATH=/bin", "LD_LIBRARY_PATH=/opt", "FSPROTECT_USER=alice"}
	if !slices.Equal(got, want) {
		t.Fatalf("sessionEnv = %v, want %v", got, want)
	}
}

func TestProcStatusAndPIDNamespace(t *testing.T) {
	if n, err := procStatusField(int32(os.Getpid()), "Tgid"); err != nil || n != os.Getpid() {
		t.Fatalf("Tgid = %d, %v", n, err)
	}
	pids, err := nsPIDs()
	if err != nil || len(pids) == 0 {
		t.Fatalf("NSpid = %v, %v", pids, err)
	}
}

// "sudo fsprotect login -all-apps" reaches the daemon as uid 0: for a vault
// user not bound to uid 0 that would unlock every root process.
func TestAllAppsRefusedForRootUnlessBound(t *testing.T) {
	e := newFeatureEnv(t)
	docs := e.mkdir("home/alice/docs")
	e.ok("useradd alice", e.asRoot(request{Op: "useradd", User: "alice", Password: secret("alice-pass-1"), Paths: []string{docs}}))
	r := e.d.dispatch(&unix.Ucred{Pid: int32(os.Getpid()), Uid: 0}, request{Op: "login", User: "alice", Password: secret("alice-pass-1"), AllApps: true})
	if r.OK || !strings.Contains(r.Error, "every root process") {
		t.Fatalf("root all-apps login: %+v", r)
	}
	if _, ok := e.unlockedUIDs.get(0); ok {
		t.Fatal("uid 0 got an all-apps unlock")
	}
}

// login -all-apps -for: the kernel gets the bound (unlock_expiry) when every
// unlock of the uid is limited; the daemon locks each one at its deadline.
func TestAllAppsTimeLimit(t *testing.T) {
	e := newFeatureEnv(t)
	uid := uint32(1000)
	pid := int32(os.Getpid())
	caller := &unix.Ucred{Pid: pid, Uid: uid}
	e.ok("useradd alice", e.asRoot(request{Op: "useradd", User: "alice", UID: &uid, Password: secret("alice-pass-1"), Paths: []string{e.mkdir("home/a")}}))
	e.ok("useradd bob", e.asRoot(request{Op: "useradd", User: "bob", Password: secret("bob-pass-1"), Paths: []string{e.mkdir("home/b")}}))

	e.fails("-for without -all-apps", e.d.dispatch(caller, request{Op: "login", User: "alice", Password: secret("alice-pass-1"), ForSeconds: 60}), "only with -all-apps")
	e.fails("-for too long", e.d.dispatch(caller, request{Op: "login", User: "alice", Password: secret("alice-pass-1"), AllApps: true, ForSeconds: 32 * 24 * 3600}), "time limit")
	e.fails("-for overflow", e.d.dispatch(caller, request{Op: "login", User: "alice", Password: secret("alice-pass-1"), AllApps: true, ForSeconds: 9223372037}), "time limit")

	before := bootNow()
	e.ok("alice for 1h", e.d.dispatch(caller, request{Op: "login", User: "alice", Password: secret("alice-pass-1"), AllApps: true, ForSeconds: 3600}))
	hour := uint64(time.Hour)
	until, ok := e.unlockExpiry.get(uid)
	if m, _ := e.unlockedUIDs.get(uid); m != bitA || !ok || until < before+hour || until > bootNow()+hour {
		t.Fatalf("after 1h unlock: mask %b, bound %d (ok=%v), want %b and about now+1h", m, until, ok, bitA)
	}

	// An unlimited unlock on the same uid: the kernel can't bound the entry
	// any more, the daemon still ends alice's on time.
	e.ok("bob until logout", e.d.dispatch(caller, request{Op: "login", User: "bob", Password: secret("bob-pass-1"), AllApps: true}))
	if _, ok := e.unlockExpiry.get(uid); ok {
		t.Fatal("kernel bound kept although bob's unlock has none")
	}
	e.d.expireUnlocks(before + hour/2)
	if m, _ := e.unlockedUIDs.get(uid); m != bitA|bitB {
		t.Fatalf("expired early: mask %b", m)
	}
	e.d.expireUnlocks(bootNow() + 2*hour)
	if m, _ := e.unlockedUIDs.get(uid); m != bitB {
		t.Fatalf("after alice's deadline: mask %b, want bob only", m)
	}

	// Re-login with a limit replaces the old one; logout clears everything.
	e.ok("bob for 30s", e.d.dispatch(caller, request{Op: "login", User: "bob", Password: secret("bob-pass-1"), AllApps: true, ForSeconds: 30}))
	if until, ok := e.unlockExpiry.get(uid); !ok || until > bootNow()+uint64(30*time.Second) {
		t.Fatalf("bound after bob's 30s unlock: %d %v", until, ok)
	}
	e.ok("logout", e.d.dispatch(caller, request{Op: "logout"}))
	if _, ok := e.unlockedUIDs.get(uid); ok {
		t.Fatal("unlock survived logout")
	}
	if _, ok := e.unlockExpiry.get(uid); ok {
		t.Fatal("bound survived logout")
	}
	if len(e.d.unlockDeadlines) != 0 {
		t.Fatalf("deadlines left after logout: %v", e.d.unlockDeadlines)
	}
}

// logout needs no password, so it must not reveal which vault users exist or
// which Linux UID they are bound to.
func TestLogoutRevealsNothing(t *testing.T) {
	e := newFeatureEnv(t)
	uid := uint32(1000)
	e.ok("useradd alice", e.asRoot(request{Op: "useradd", User: "alice", UID: &uid, Password: secret("alice-pass-1"), Paths: []string{e.mkdir("home/a")}}))
	other := &unix.Ucred{Pid: int32(os.Getpid()), Uid: 2000}

	unknown := e.d.dispatch(other, request{Op: "logout", User: "nobody-here"})
	bound := e.d.dispatch(other, request{Op: "logout", User: "alice"})
	if !unknown.OK || !bound.OK || unknown.Error != "" || bound.Error != "" {
		t.Fatalf("logout answers differ or fail: unknown=%+v bound=%+v", unknown, bound)
	}

	// And it still locks the caller's own unlock.
	me := &unix.Ucred{Pid: int32(os.Getpid()), Uid: uid}
	e.ok("all-apps", e.d.dispatch(me, request{Op: "login", User: "alice", Password: secret("alice-pass-1"), AllApps: true}))
	e.ok("logout alice", e.d.dispatch(me, request{Op: "logout", User: "alice"}))
	if _, ok := e.unlockedUIDs.get(uid); ok {
		t.Fatal("logout -user alice left the unlock")
	}
}

// login, logout, passwd and recover are open to everyone. Without a password
// none of them may write much to the log: an idle logout nothing at all, and
// a name no user can have is refused before it is logged.
func TestUnprivilegedCannotFloodLog(t *testing.T) {
	e := newFeatureEnv(t)
	buf := captureLog(t)
	c := &unix.Ucred{Pid: int32(os.Getpid()), Uid: 1000}
	long := strings.Repeat("x", 60000)
	for range 50 {
		e.ok("idle logout", e.d.dispatch(c, request{Op: "logout"}))
		e.ok("logout of an unknown user", e.d.dispatch(c, request{Op: "logout", User: "nobody-here"}))
		for _, op := range []string{"login", "logout", "passwd", "recover"} {
			e.fails(op+" with a huge name", e.d.dispatch(c, request{Op: op, User: long, Password: secret("x")}), "invalid user name")
		}
	}
	if buf.Len() != 0 {
		t.Fatalf("logged %d bytes: %.200s", buf.Len(), buf)
	}
}

// A panic while handling one request must not end the daemon.
func TestPanicInRequestIsContained(t *testing.T) {
	e := newFeatureEnv(t)
	inodes := e.d.maps.inodes
	e.d.maps.inodes = nil // makes reload panic
	r := e.d.safeDispatch(e.root, request{Op: "reload"})
	if r.OK || r.Error != "internal error" {
		t.Fatalf("panicking request: %+v", r)
	}
	e.d.maps.inodes = inodes
	e.ok("reload afterwards (no lock left held)", e.asRoot(request{Op: "reload"}))
}

// Over the connection limit the daemon answers and hangs up without reading
// the request; the client must show that answer, not "broken pipe".
func TestClientShowsReplySentBeforeHangup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	ln, err := listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			writeResponse(c, response{Error: "too many open connections; try again"})
			c.Close()
		}
	}()
	for range 200 {
		r, err := sendRequest(path, request{Op: "logout"})
		if err != nil || !strings.Contains(r.Error, "too many") {
			t.Fatalf("got %+v, %v", r, err)
		}
	}
}
