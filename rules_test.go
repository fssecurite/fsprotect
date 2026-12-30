package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func ik(ino uint64) ProtectorInodeKey { return ProtectorInodeKey{Dev: 1, Ino: ino} }

func set(keys ...ProtectorInodeKey) keySet {
	s := keySet{}
	for _, k := range keys {
		s[k] = struct{}{}
	}
	return s
}

const (
	bitA = uint64(1) << 0
	bitB = uint64(1) << 1
	bitC = uint64(1) << 2
)

var (
	rootA  = rootRef{0, "/a"}
	rootA2 = rootRef{0, "/a2"}
	rootB  = rootRef{1, "/b"}
	rootC  = rootRef{2, "/c"}
	rootDB = rootRef{ownRoot, "/etc/fsprotect"}
)

// The tests name each root's inodes; its mask is just the owner's bit.
func maskOf(r rootRef) uint64 {
	if r.user == ownRoot {
		return 0
	}
	return 1 << r.user
}

func scans(m map[rootRef][]ProtectorInodeKey) map[rootRef]rootScan {
	out := map[rootRef]rootScan{}
	for r, keys := range m {
		out[r] = rootScan{maskOf(r), keys}
	}
	return out
}

func states(m map[rootRef]keySet) map[rootRef]rootState {
	out := map[rootRef]rootState{}
	for r, keys := range m {
		out[r] = rootState{maskOf(r), keys}
	}
	return out
}

func sortedDels(p rulePlan) []uint64 {
	var out []uint64
	for _, k := range p.dels {
		out = append(out, k.Ino)
	}
	slices.Sort(out)
	return out
}

func TestPlanRules(t *testing.T) {
	type tc struct {
		name     string
		scanned  map[rootRef][]ProtectorInodeKey
		derived  map[rootRef]keySet
		live     map[ProtectorInodeKey]uint64
		removed  map[rootRef]bool
		puts     map[ProtectorInodeKey]uint64
		dels     []uint64
		derivedA keySet // expected derived[rootA], if checked
	}
	cases := []tc{
		{
			name:    "first apply protects everything",
			scanned: map[rootRef][]ProtectorInodeKey{rootA: {ik(1), ik(2)}, rootDB: {ik(9)}},
			live:    map[ProtectorInodeKey]uint64{},
			puts:    map[ProtectorInodeKey]uint64{ik(1): bitA, ik(2): bitA, ik(9): 0},
		},
		{
			// Root renames a folder above /a, then runs reload: the path is
			// gone, but the inodes stay protected.
			name:     "moved root keeps its inodes",
			scanned:  map[rootRef][]ProtectorInodeKey{rootA: nil},
			derived:  map[rootRef]keySet{rootA: set(ik(1), ik(2))},
			live:     map[ProtectorInodeKey]uint64{ik(1): bitA, ik(2): bitA},
			puts:     map[ProtectorInodeKey]uint64{},
			derivedA: set(ik(1), ik(2)),
		},
		{
			// ... or puts a new folder (or a mount) where /a was.
			name:     "replaced root protects old and new inode",
			scanned:  map[rootRef][]ProtectorInodeKey{rootA: {ik(3)}},
			derived:  map[rootRef]keySet{rootA: set(ik(1))},
			live:     map[ProtectorInodeKey]uint64{ik(1): bitA},
			puts:     map[ProtectorInodeKey]uint64{ik(3): bitA},
			derivedA: set(ik(1), ik(3)),
		},
		{
			name:     "inode the kernel forgot is dropped from history",
			scanned:  map[rootRef][]ProtectorInodeKey{rootA: {ik(1)}},
			derived:  map[rootRef]keySet{rootA: set(ik(1), ik(2))},
			live:     map[ProtectorInodeKey]uint64{ik(1): bitA},
			puts:     map[ProtectorInodeKey]uint64{},
			derivedA: set(ik(1)),
		},
		{
			// Root adds user C on a folder holding another name of A's file
			// (an entry the hooks recorded): the file locks for both.
			name:    "new root never widens an existing mask",
			scanned: map[rootRef][]ProtectorInodeKey{rootC: {ik(5)}},
			live:    map[ProtectorInodeKey]uint64{ik(5): bitA},
			puts:    map[ProtectorInodeKey]uint64{ik(5): 0},
		},
		{
			name:    "owner removal deletes that root's inodes",
			scanned: map[rootRef][]ProtectorInodeKey{rootA2: {ik(3)}},
			derived: map[rootRef]keySet{rootA: set(ik(1), ik(2)), rootA2: set(ik(3))},
			live:    map[ProtectorInodeKey]uint64{ik(1): bitA, ik(2): bitA, ik(3): bitA, ik(8): bitA},
			removed: map[rootRef]bool{rootA: true},
			puts:    map[ProtectorInodeKey]uint64{},
			dels:    []uint64{1, 2}, // ik(8), from the hooks, stays
		},
		{
			name:    "owner removal widens an inode shared with another root",
			scanned: map[rootRef][]ProtectorInodeKey{rootB: {ik(7)}},
			derived: map[rootRef]keySet{rootA: set(ik(7)), rootB: set(ik(7))},
			live:    map[ProtectorInodeKey]uint64{ik(7): bitA & bitB},
			removed: map[rootRef]bool{rootA: true},
			puts:    map[ProtectorInodeKey]uint64{ik(7): bitB},
		},
		{
			name:     "root missing from the db without removal is kept",
			scanned:  map[rootRef][]ProtectorInodeKey{rootB: {ik(4)}},
			derived:  map[rootRef]keySet{rootA: set(ik(1))},
			live:     map[ProtectorInodeKey]uint64{ik(1): bitA},
			puts:     map[ProtectorInodeKey]uint64{ik(4): bitB},
			derivedA: set(ik(1)),
		},
		{
			name:    "unchanged rules change nothing",
			scanned: map[rootRef][]ProtectorInodeKey{rootA: {ik(1)}, rootB: {ik(2)}},
			derived: map[rootRef]keySet{rootA: set(ik(1)), rootB: set(ik(2))},
			live:    map[ProtectorInodeKey]uint64{ik(1): bitA, ik(2): bitB},
			puts:    map[ProtectorInodeKey]uint64{},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := planRules(scans(c.scanned), states(c.derived), c.live, c.removed, 0)
			if fmt.Sprint(p.puts) != fmt.Sprint(c.puts) {
				t.Errorf("puts = %v, want %v", p.puts, c.puts)
			}
			if got := sortedDels(p); !slices.Equal(got, c.dels) {
				t.Errorf("dels = %v, want %v", got, c.dels)
			}
			if c.derivedA != nil && fmt.Sprint(p.derived[rootA].keys) != fmt.Sprint(c.derivedA) {
				t.Errorf("derived[A] = %v, want %v", p.derived[rootA].keys, c.derivedA)
			}
		})
	}
}

func TestReleasedRoots(t *testing.T) {
	cur := &DB{Users: []*User{{ID: 0, Name: "a", Paths: []string{"/a", "/a2"}}, {ID: 1, Name: "b", Paths: []string{"/b"}}}}
	next := cur.clone()
	next.Users[0].Paths = []string{"/a2", "/a3"}
	if got := releasedRoots(cur, next); len(got) != 1 || !got[rootA] {
		t.Fatalf("releasedRoots after removal = %v, want only %v", got, rootA)
	}
	next = cur.clone()
	if _, err := next.Users[1].setAccess([]string{"/b"}, "read"); err != nil {
		t.Fatal(err)
	}
	if got := releasedRoots(cur, next); len(got) != 1 || !got[rootB] {
		t.Fatalf("releasedRoots after an access change = %v, want only %v", got, rootB)
	}
}

func TestPlanRulesAccess(t *testing.T) {
	readA := bitA | accessRead
	rwA := bitA | accessRead | accessWrite

	// A new root carries its access in the mask.
	p := planRules(map[rootRef]rootScan{rootA: {readA, []ProtectorInodeKey{ik(1)}}}, nil, map[ProtectorInodeKey]uint64{}, nil, 0)
	if p.puts[ik(1)] != readA {
		t.Fatalf("mask %b, want %b", p.puts[ik(1)], readA)
	}

	// The owner widens access (released): the mask widens.
	derived := map[rootRef]rootState{rootA: {readA, set(ik(1))}}
	live := map[ProtectorInodeKey]uint64{ik(1): readA}
	p = planRules(map[rootRef]rootScan{rootA: {rwA, []ProtectorInodeKey{ik(1)}}}, derived, live, map[rootRef]bool{rootA: true}, 0)
	if p.puts[ik(1)] != rwA {
		t.Fatalf("widened mask %b, want %b", p.puts[ik(1)], rwA)
	}

	// Without the owner (not released), access never widens...
	p = planRules(map[rootRef]rootScan{rootA: {rwA, []ProtectorInodeKey{ik(1)}}}, derived, live, nil, 0)
	if m, ok := p.puts[ik(1)]; ok {
		t.Fatalf("access widened to %b without the owner", m)
	}
	// ... but it can always narrow.
	p = planRules(map[rootRef]rootScan{rootA: {bitA, []ProtectorInodeKey{ik(1)}}}, derived, live, nil, 0)
	if p.puts[ik(1)] != bitA {
		t.Fatalf("narrowed mask %b, want %b", p.puts[ik(1)], bitA)
	}

	// An inode under two roots gets only the access both allow.
	p = planRules(map[rootRef]rootScan{
		rootA:  {rwA, []ProtectorInodeKey{ik(1), ik(2)}},
		rootA2: {readA, []ProtectorInodeKey{ik(2)}},
	}, nil, map[ProtectorInodeKey]uint64{}, nil, 0)
	if p.puts[ik(1)] != rwA || p.puts[ik(2)] != readA {
		t.Fatalf("masks %b %b, want %b %b", p.puts[ik(1)], p.puts[ik(2)], rwA, readA)
	}
}

func TestAccessParseAndPaths(t *testing.T) {
	for in, want := range map[string]string{
		"": "none", "none": "none", "read": "read", "R": "read",
		"write": "write", "read,write": "read,write", "rw": "read,write", "write, read": "read,write",
		"create": "create", "c": "create", "delete": "delete", "d": "delete",
		"delete,create": "create,delete", "all": "read,write,create,delete",
		"read,write,create,delete": "read,write,create,delete",
	} {
		if _, got, err := parseAccess(in); err != nil || got != want {
			t.Errorf("parseAccess(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, _, err := parseAccess("chmod"); err == nil {
		t.Error("parseAccess accepted chmod")
	}

	u := &User{Name: "a", Paths: []string{"/a", "/b"}}
	if n, err := u.setAccess([]string{"/a"}, "read"); err != nil || n != 1 || u.info().Access["/a"] != "read" {
		t.Fatalf("setAccess: n=%d err=%v access=%v", n, err, u.Access)
	}
	if _, err := u.setAccess([]string{"/c"}, "read"); err == nil {
		t.Error("setAccess on a path the user doesn't protect")
	}
	db := &DB{Users: []*User{u}}
	c := db.clone()
	c.Users[0].Access["/a"] = "write"
	if u.Access["/a"] != "read" {
		t.Fatal("clone shares the access map")
	}
	// A replaced path keeps its access; a removed one loses it.
	if err := db.replacePath(u, "/a", "/tmp"); err != nil {
		t.Fatal(err)
	}
	if u.Access["/tmp"] != "read" || u.Access["/a"] != "" {
		t.Fatalf("after replacePath: %v", u.Access)
	}
	if _, err := db.removePaths(u, []string{"/tmp"}); err != nil || len(u.Access) != 0 {
		t.Fatalf("after removePaths: %v %v", u.Access, err)
	}
	if n, _ := u.setAccess([]string{"/b"}, "none"); n != 0 {
		t.Fatal("none on a path with no access counted as a change")
	}
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &buf
}

func TestEventFolderFoldsAndIsBounded(t *testing.T) {
	buf := captureLog(t)
	f := &eventFolder{window: time.Minute}
	now := time.Now()

	for i := 0; i < 5; i++ {
		f.log("same line", now)
	}
	if n := strings.Count(buf.String(), "same line"); n != 1 {
		t.Fatalf("repeats logged %d times before the window ended, want 1", n)
	}
	f.flush(now.Add(time.Minute), false)
	if !strings.Contains(buf.String(), "repeated 4 more time(s)") {
		t.Fatalf("no summary after the window:\n%s", buf.String())
	}

	buf.Reset()
	for i := 0; i < 3*maxFolded; i++ {
		f.log(fmt.Sprintf("distinct %d", i), now)
	}
	if len(f.seen) > maxFolded {
		t.Fatalf("tracking %d lines, limit %d", len(f.seen), maxFolded)
	}
	if lines := strings.Count(buf.String(), "\n"); lines > maxFolded {
		t.Fatalf("logged %d lines for distinct events, limit %d", lines, maxFolded)
	}
	f.flush(now.Add(2*time.Minute), true)
	if !strings.Contains(buf.String(), "more event(s) with other details not logged") || f.dropped != 0 {
		t.Fatalf("dropped events not reported:\n%s", buf.String()[max(0, buf.Len()-300):])
	}
}

func TestUIDLocksSerializePerUID(t *testing.T) {
	var l uidLocks
	var mu sync.Mutex
	inside, maxInside := 0, 0
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := l.lock(1000)
			mu.Lock()
			inside++
			maxInside = max(maxInside, inside)
			mu.Unlock()
			time.Sleep(time.Millisecond)
			mu.Lock()
			inside--
			mu.Unlock()
			unlock()
		}()
	}
	wg.Wait()
	if maxInside != 1 {
		t.Fatalf("%d password checks ran at once for one uid, want 1", maxInside)
	}
	if len(l.locks) != 0 {
		t.Fatalf("unused locks kept: %d", len(l.locks))
	}

	// Another uid is not held up by one that is busy.
	unlock := l.lock(1000)
	done := make(chan struct{})
	go func() { l.lock(1001)(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("uid 1001 waited for uid 1000")
	}
	unlock()
}

func TestConnLimiter(t *testing.T) {
	var l connLimiter
	for i := 0; i < maxConnsPerUID; i++ {
		if !l.acquire(1000) {
			t.Fatalf("connection %d refused", i)
		}
	}
	if l.acquire(1000) {
		t.Fatal("one uid got more than maxConnsPerUID connections")
	}
	if !l.acquire(1001) || !l.acquire(0) {
		t.Fatal("other users (or root) were crowded out")
	}
	l.release(1000)
	if !l.acquire(1000) {
		t.Fatal("released slot not reusable")
	}
	for i := 0; i < maxConnsPerUID; i++ {
		l.release(1000)
	}
	l.release(1001)
	l.release(0)
	if l.total != 0 || len(l.byUID) != 0 {
		t.Fatalf("limiter leaked: total=%d byUID=%v", l.total, l.byUID)
	}
}

func TestLoadDBRejectsSharedIDs(t *testing.T) {
	for name, body := range map[string]string{
		"duplicate id":   `{"version":1,"users":[{"id":0,"name":"a","paths":[]},{"id":0,"name":"b","paths":[]}]}`,
		"duplicate name": `{"version":1,"users":[{"id":0,"name":"a","paths":[]},{"id":1,"name":"a","paths":[]}]}`,
		"id too big":     `{"version":1,"users":[{"id":64,"name":"a","paths":[]}]}`,
		"null user":      `{"version":1,"users":[null]}`,
	} {
		p := filepath.Join(t.TempDir(), "db")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadDB(p, false); err == nil {
			t.Errorf("%s: loadDB accepted %s", name, body)
		}
	}
}

func TestIsWithinAndOwnFolders(t *testing.T) {
	for _, c := range []struct {
		p, root string
		want    bool
	}{
		{"/etc/fsprotect", "/etc/fsprotect", true},
		{"/etc/fsprotect/x", "/etc/fsprotect", true},
		{"/etc/fsprotect2", "/etc/fsprotect", false},
		{"/etc", "/etc/fsprotect", false},
		{"/anything", "/", true},
	} {
		if got := isWithin(c.p, c.root); got != c.want {
			t.Errorf("isWithin(%q, %q) = %v, want %v", c.p, c.root, got, c.want)
		}
	}
	if err := refuseOwnFolders([]string{"/etc/fsprotect2"}, "/etc/fsprotect"); err != nil {
		t.Errorf("sibling refused: %v", err)
	}
	if err := refuseOwnFolders([]string{pinDirPath + "/x"}, "/etc/fsprotect"); err == nil {
		t.Error("pin folder accepted")
	}
}

func TestFormatEventReasons(t *testing.T) {
	d := &daemon{db: &DB{}}
	ev := ProtectorAuditEvent{Action: 1, Reason: reasonDisconnected, SessionUser: noSession, Target: 42}
	copy(ev.Name[:], []int8{'s', 'e', 'c'})
	if got := d.formatEvent(&ev); !strings.Contains(got, `[BLOCKED] open name="sec" ino=42`) || !strings.Contains(got, "reason=opened-by-handle") {
		t.Fatalf("formatEvent = %q", got)
	}
	allowed := ProtectorAuditEvent{Action: 1, Reason: reasonAllowed, SessionUser: 0, Target: 42}
	copy(allowed.Name[:], []int8{'s', 'e', 'c'})
	if got := d.formatEvent(&allowed); !strings.Contains(got, `[ALLOWED] open name="sec" ino=42`) {
		t.Fatalf("formatEvent(allowed) = %q", got)
	}
}

func TestAuditEventDecode(t *testing.T) {
	// struct audit_event in protector.bpf.c is 104 bytes.
	if n := binary.Size(ProtectorAuditEvent{}); n != 104 {
		t.Fatalf("ProtectorAuditEvent is %d bytes, the C struct is 104", n)
	}
	raw := make([]byte, 104)
	binary.NativeEndian.PutUint64(raw[0:], 7)    // target
	binary.NativeEndian.PutUint32(raw[8:], 1234) // pid
	binary.NativeEndian.PutUint32(raw[16:], 0)   // session_user
	raw[20], raw[21] = actKill, 3                // action, reason
	copy(raw[24:], "bash")                       // comm
	var ev ProtectorAuditEvent
	if _, err := binary.Decode(raw, binary.NativeEndian, &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Target != 7 || ev.Pid != 1234 || ev.Action != actKill || cstr(ev.Comm[:]) != "bash" {
		t.Fatalf("decoded %+v", ev)
	}
}

func TestPlanRulesDroppedUser(t *testing.T) {
	// A's root is gone with A. Besides its own inodes, an entry only the
	// hooks recorded (ik(8), a hard link made in A's session) carries A's
	// bit: it goes too. B's inode stays.
	derived := map[rootRef]rootState{rootA: {bitA, set(ik(1))}, rootB: {bitB, set(ik(2))}}
	live := map[ProtectorInodeKey]uint64{ik(1): bitA, ik(2): bitB, ik(8): bitA | accessRead, ik(9): 0}
	p := planRules(map[rootRef]rootScan{rootB: {bitB, []ProtectorInodeKey{ik(2)}}}, derived, live,
		map[rootRef]bool{rootA: true}, bitA)
	if got := sortedDels(p); !slices.Equal(got, []uint64{1, 8}) {
		t.Fatalf("dels = %v, want [1 8] (ik(9) with mask 0 belongs to no one we know)", got)
	}
	if len(p.puts) != 0 {
		t.Fatalf("puts = %v", p.puts)
	}
}

func TestRemoveUserAndReservedIDs(t *testing.T) {
	db := &DB{Version: 1}
	dir := t.TempDir()
	a, _, err := db.addUser("a", secret("password-a"), []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.addUser("b", secret("password-b"), nil); err != nil {
		t.Fatal(err)
	}
	gone, err := db.removeUser("a")
	if err != nil || gone != a || db.find("a") != nil || len(db.Users) != 1 {
		t.Fatalf("removeUser: %v %v %v", gone, err, db.Users)
	}
	if _, err := db.removeUser("a"); err == nil {
		t.Fatal("deleted a missing user")
	}
	if bits := deletedUsers(&DB{Users: []*User{a, db.Users[0]}}, db); bits != 1<<a.ID {
		t.Fatalf("deletedUsers = %b", bits)
	}
	// While a's old id is reserved, the next user gets another one.
	c, _, err := db.addUser("c", secret("password-c"), nil, a.ID)
	if err != nil || c.ID == a.ID {
		t.Fatalf("addUser reused reserved id %d: %v", a.ID, err)
	}
}

func TestAuditLogRouting(t *testing.T) {
	dir := t.TempDir()
	mainPath := filepath.Join(dir, "fsprotect.log")
	w, closeLogs, err := openAuditLogs(mainPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	l := log.New(w, "", log.LstdFlags)
	l.Print(`Protection active`)
	l.Print(`[ALLOWED] open name="a.txt" ino=1 pid=10 uid=1000 comm="cat" session=0`)
	l.Print(`[BLOCKED] open name="[TAMPER].txt" ino=2 pid=11 uid=0 comm="cat" session=none`)
	l.Print(`[TAMPER] signal to daemon pid=1 refused, from pid=12 uid=1000 comm="kill" session=none`)
	l.Print(`[AUTH] ok user=vinod pid=13 uid=1000 unlocked=[/vault]`)
	l.Print(`[ADMIN] added user vinod (id 0) protecting [/vault], by pid=14`)
	closeLogs()

	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("reading %s: %v", name, err)
		}
		return string(b)
	}
	mainLog := read("fsprotect.log")
	for _, want := range []string{"Protection active", "[ALLOWED]", "[BLOCKED]", "[TAMPER]", "[AUTH]", "[ADMIN]"} {
		if !strings.Contains(mainLog, want) {
			t.Errorf("fsprotect.log missing %q:\n%s", want, mainLog)
		}
	}
	allowed := read("allowed.log")
	if !strings.Contains(allowed, "[ALLOWED]") || strings.Contains(allowed, "[BLOCKED]") {
		t.Errorf("unexpected allowed.log:\n%s", allowed)
	}
	blocked := read("blocked.log")
	if !strings.Contains(blocked, "[BLOCKED]") || strings.Contains(blocked, "signal to daemon") {
		t.Errorf("unexpected blocked.log:\n%s", blocked)
	}
	tamper := read("tamper.log")
	if !strings.Contains(tamper, "[TAMPER]") || strings.Contains(tamper, `[TAMPER].txt`) {
		t.Errorf("unexpected tamper.log:\n%s", tamper)
	}
	actions := read("actions.log")
	if !strings.Contains(actions, "[AUTH]") || !strings.Contains(actions, "[ADMIN]") || strings.Contains(actions, "[BLOCKED]") {
		t.Errorf("unexpected actions.log:\n%s", actions)
	}
}

func TestLoadDBValidatesAppsAndAllowUsers(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string, u *User) string {
		db := &DB{Version: 1, Users: []*User{u}}
		p := filepath.Join(dir, name)
		if err := db.save(p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	base := func() *User {
		u := &User{ID: 0, Name: "alice", Paths: []string{dir}}
		if err := u.setPassword(secret("password-alice")); err != nil {
			t.Fatal(err)
		}
		return u
	}

	u1 := base()
	u1.Apps = map[string][]string{dir: {"nginx"}} // relative path
	if _, err := loadDB(mk("bad-app.json", u1), false); err == nil || !strings.Contains(err.Error(), "invalid app path") {
		t.Fatalf("expected invalid app path error, got: %v", err)
	}

	u2 := base()
	u2.AllowUsers = map[string][]uint32{dir: {invalidUID}}
	if _, err := loadDB(mk("bad-uid.json", u2), false); err == nil || !strings.Contains(err.Error(), "invalid allowed uid") {
		t.Fatalf("expected invalid allowed uid error, got: %v", err)
	}

	u3 := base()
	u3.Apps = map[string][]string{dir: {"/usr/sbin/nginx"}}
	u3.AllowUsers = map[string][]uint32{dir: {33}}
	if _, err := loadDB(mk("ok.json", u3), false); err != nil {
		t.Fatalf("unexpected error for valid db: %v", err)
	}
}
