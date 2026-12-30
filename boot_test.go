package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cilium/ebpf/rlimit"
)

// bootTree makes a system with the packaged service installed.
func bootTree(t *testing.T, e *featureEnv, enabled bool) (root, link, unit, exe string) {
	t.Helper()
	root = filepath.Join(e.base, "sys")
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	wants := e.mkdir("sys/etc/systemd/system/multi-user.target.wants")
	e.mkdir("sys/usr/lib/systemd/system")
	exe = e.mkfile("sys/usr/bin/fsprotect")
	unit = filepath.Join(root, "usr/lib/systemd/system", serviceUnit)
	must(os.WriteFile(unit, []byte("[Service]\n# ExecStart=/no\nExecStart=@/usr/bin/fsprotect @fsprotect run\n"), 0o644))
	link = filepath.Join(wants, serviceUnit)
	if enabled {
		must(os.Symlink(unit, link))
	}
	return root, link, unit, exe
}

func TestFindBootService(t *testing.T) {
	e := newFeatureEnv(t)
	root, link, unit, exe := bootTree(t, e, false)
	if b := findBootService(root); len(b.files) != 0 {
		t.Fatalf("not enabled, but guarding %v", b.files)
	}
	if err := os.Symlink(unit, link); err != nil {
		t.Fatal(err)
	}
	b := findBootService(root)
	for _, p := range []string{link, unit, exe} {
		if !slices.Contains(b.files, p) {
			t.Errorf("%s isn't guarded: %v", p, b.files)
		}
	}
	// Masked: /dev/null itself must never be locked.
	if err := os.Symlink("/dev/null", filepath.Join(root, "etc/systemd/system", serviceUnit)); err != nil {
		t.Fatal(err)
	}
	if b := findBootService(root); !b.masked || slices.Contains(b.files, "/dev/null") {
		t.Fatalf("masked: %+v", b)
	}
	if b := findBootService(""); len(b.files) != 0 {
		t.Fatal("empty root")
	}
}

// Enabled: files are read-only for all, folders are fixed, unit folders
// (made if absent) take no new unit. Enabling later is picked up by reload.
func TestBootServiceGuarded(t *testing.T) {
	e := newFeatureEnv(t)
	root, link, unit, exe := bootTree(t, e, false)
	dirs := newMem[ProtectorInodeKey, uint8]()
	e.d.bootRoot, e.d.maps.dirs = root, dirs
	e.ok("reload", e.asRoot(request{Op: "reload"}))
	e.unprotected("unit while not enabled", e.key(unit))

	if err := os.Symlink(unit, link); err != nil {
		t.Fatal(err)
	}
	e.ok("reload", e.asRoot(request{Op: "reload"}))
	mounts, err := readMounts()
	if err != nil {
		t.Fatal(err)
	}
	linkKey, err := inodeKeyFor(link, mounts, false)
	if err != nil {
		t.Fatal(err)
	}
	e.protectedFor("enable link", linkKey, accessRead)
	e.protectedFor("unit", e.key(unit), accessRead)
	e.protectedFor("program", e.key(exe), accessRead)
	for dir, want := range map[string]uint8{
		"etc/systemd/system":                         dirFixed | dirUnits,
		"etc/systemd/system.control":                 dirFixed | dirUnits,
		"usr/local/lib/systemd/system":               dirFixed | dirUnits,
		"usr/bin":                                    dirFixed,
		"etc/systemd/system/multi-user.target.wants": dirFixed,
	} {
		if got, _ := dirs.get(e.key(filepath.Join(root, dir))); got != want {
			t.Errorf("%s has flags %d, want %d", dir, got, want)
		}
	}
}

// Both builds pass the kernel's checks. Needs root (run in a VM): it loads
// the programs but attaches nothing.
func TestKernelAcceptsBothBuilds(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	spec, kr, _, err := selectKernelSpec()
	if err != nil {
		t.Fatal(err)
	}
	d := &daemon{}
	if err := d.load(spec, kr.args, ProtectorInodeKey{}); err != nil {
		t.Fatalf("full build: %+v", err)
	}
	d.objs.Close()
	d = &daemon{}
	if err := d.loadLegacy(ProtectorInodeKey{}); err != nil {
		t.Fatalf("bounded-loop build: %+v", err)
	}
	d.objs.Close()
}

func TestIsJournald(t *testing.T) {
	proc := t.TempDir()
	mk := func(pid, exe, cgroup string) {
		d := filepath.Join(proc, pid)
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		os.Symlink(exe, filepath.Join(d, "exe"))
		os.WriteFile(filepath.Join(d, "cgroup"), []byte(cgroup+"\n"), 0o644)
	}
	const exe, cg = "/usr/lib/systemd/systemd-journald", "0::/system.slice/systemd-journald.service"
	mk("1", exe, cg)
	mk("2", "/root/systemd-journald", cg)
	mk("3", exe, "0::/user.slice/user-0.slice")
	mk("4", exe, "0::/system.slice/evil.service")
	for pid, want := range map[uint32]bool{1: true, 2: false, 3: false, 4: false, 5: false} {
		if got := isJournald(proc, pid); got != want {
			t.Errorf("pid %d: %v, want %v", pid, got, want)
		}
	}
}

func TestExecStartQuoted(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		line string
		want string
	}{
		{`ExecStart=@/usr/bin/fsprotect @fsprotect run`, `/usr/bin/fsprotect`},
		{`ExecStart="/usr/local/bin/fsprotect" run`, `/usr/local/bin/fsprotect`},
		{`ExecStart=@"/usr/bin/my fsprotect" run`, `/usr/bin/my fsprotect`},
	}
	for i, tc := range cases {
		p := filepath.Join(dir, "u"+string(rune('0'+i))+".service")
		if err := os.WriteFile(p, []byte("[Service]\n"+tc.line+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := execStart(p); got != tc.want {
			t.Errorf("execStart(%q) = %q, want %q", tc.line, got, tc.want)
		}
	}
}

func TestParseNSInum(t *testing.T) {
	if got := parseNSInum("mnt:[4026531832]"); got != 4026531832 {
		t.Fatalf("parseNSInum = %d, want 4026531832", got)
	}
	if got := parseNSInum("net:[4026531832]"); got != 0 {
		t.Fatalf("expected 0 for non-mnt ns, got %d", got)
	}
	if got := parseNSInum("bad"); got != 0 {
		t.Fatalf("expected 0 for invalid input, got %d", got)
	}
	if hostMntNSInum() == 0 {
		t.Error("expected non-zero host mount namespace inum on Linux")
	}
}
