package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func testMakeFilesAndDirs(t *testing.T) (dir1, dir2, file1, file2 string) {
	t.Helper()
	base := t.TempDir()
	// Resolve symlinks on TempDir (e.g. if /tmp is a symlink) so paths match normalized output.
	realBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}
	dir1 = filepath.Join(realBase, "vault1")
	dir2 = filepath.Join(realBase, "vault2")
	file1 = filepath.Join(realBase, "secret1.txt")
	file2 = filepath.Join(realBase, "secret2.txt")
	for _, d := range []string{dir1, dir2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{file1, file2} {
		if err := os.WriteFile(f, []byte("top-secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir1, dir2, file1, file2
}

func TestUserAddRecoveryKeyAndPasswordChange(t *testing.T) {
	dir1, _, file1, _ := testMakeFilesAndDirs(t)
	dbPath := filepath.Join(t.TempDir(), "fsprotect.db")

	db, err := loadDB(dbPath, true)
	if err != nil {
		t.Fatalf("loadDB: %v", err)
	}
	_, recKey, err := db.addUser("alice", secret("initial-pw-1"), []string{dir1, file1})
	if err != nil {
		t.Fatalf("addUser: %v", err)
	}

	keyPat := regexp.MustCompile(`^[A-Z2-7]{4}(-[A-Z2-7]{4}){7}$`)
	if !keyPat.MatchString(recKey) {
		t.Fatalf("unexpected recovery key format: %q", recKey)
	}

	if err := db.save(dbPath); err != nil {
		t.Fatalf("save: %v", err)
	}
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), recKey) || strings.Contains(string(raw), string(normalizeRecoveryKey(secret(recKey)))) {
		t.Fatal("plaintext recovery key leaked into database file")
	}
	if strings.Contains(string(raw), "initial-pw-1") {
		t.Fatal("plaintext password leaked into database file")
	}

	reloaded, err := loadDB(dbPath, false)
	if err != nil {
		t.Fatalf("reload db: %v", err)
	}
	u := reloaded.find("alice")
	if u == nil {
		t.Fatal("alice not found after reload")
	}
	if !checkPassword(u, secret("initial-pw-1")) || checkPassword(u, secret("wrong")) || checkPassword(nil, secret("initial-pw-1")) {
		t.Fatal("checkPassword behaved unexpectedly")
	}

	// Recovery key verification should accept formatted, lowercase, and unhyphenated variants.
	if !checkRecoveryKey(u, secret(recKey)) {
		t.Fatal("exact recovery key failed")
	}
	if !checkRecoveryKey(u, secret(strings.ToLower(strings.ReplaceAll(recKey, "-", " ")))) {
		t.Fatal("normalized recovery key failed")
	}
	if checkRecoveryKey(u, secret("AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH")) {
		t.Fatal("wrong recovery key accepted")
	}
	if checkRecoveryKey(nil, secret(recKey)) {
		t.Fatal("nil user recovery key accepted")
	}

	// Change password -> old password fails, new password works, recovery key still works.
	if err := u.setPassword(secret("short")); err == nil {
		t.Fatal("expected error for short password")
	}
	if err := u.setPassword(secret("updated-pw-2")); err != nil {
		t.Fatalf("setPassword: %v", err)
	}
	if checkPassword(u, secret("initial-pw-1")) || !checkPassword(u, secret("updated-pw-2")) {
		t.Fatal("password update did not take effect")
	}
	if !checkRecoveryKey(u, secret(recKey)) {
		t.Fatal("recovery key stopped working after normal password change")
	}

	// Recover forgotten password -> new password works.
	if !checkRecoveryKey(u, secret(recKey)) {
		t.Fatal("recovery key check failed")
	}
	if err := u.setPassword(secret("recovered-pw-3")); err != nil {
		t.Fatalf("recover setPassword: %v", err)
	}
	if !checkPassword(u, secret("recovered-pw-3")) || checkPassword(u, secret("updated-pw-2")) {
		t.Fatal("recovered password did not replace old password")
	}

	// Rotate recovery key -> old key invalid, new key valid.
	newRecKey, err := u.generateRecoveryKey()
	if err != nil {
		t.Fatalf("generateRecoveryKey: %v", err)
	}
	if newRecKey == recKey {
		t.Fatal("rotated recovery key matched previous key")
	}
	if checkRecoveryKey(u, secret(recKey)) || !checkRecoveryKey(u, secret(newRecKey)) {
		t.Fatal("recovery key rotation did not invalidate old key or validate new key")
	}
}

func TestPathValidationOwnershipAndCRUD(t *testing.T) {
	dir1, dir2, file1, file2 := testMakeFilesAndDirs(t)
	insideFile := filepath.Join(dir1, "inside.txt")
	if err := os.WriteFile(insideFile, []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	sharedDir := filepath.Dir(file1)
	fifoPath := filepath.Join(sharedDir, "my.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	hardLinkOther := filepath.Join(dir2, "linked.txt")
	if err := os.Link(file1, hardLinkOther); err != nil {
		t.Fatal(err)
	}

	// Regular files and directories accepted by normalizePaths.
	got, err := normalizePaths([]string{dir1, file1, dir1})
	if err != nil {
		t.Fatalf("normalizePaths: %v", err)
	}
	if !slices.Equal(got, []string{dir1, file1}) {
		t.Fatalf("got %v, want [%s %s]", got, dir1, file1)
	}

	// normalizeFiles requires regular files.
	if _, err := normalizeFiles([]string{dir1}); err == nil {
		t.Fatal("expected normalizeFiles to reject directory")
	}
	if gotFiles, err := normalizeFiles([]string{file1, file2}); err != nil || len(gotFiles) != 2 {
		t.Fatalf("normalizeFiles failed: %v, %v", gotFiles, err)
	}

	// Special files and system paths refused.
	for _, bad := range []string{"/", "/etc", "/proc", "/sys", "/dev", fifoPath} {
		if _, err := normalizePaths([]string{bad}); err == nil {
			t.Fatalf("expected normalizePaths to reject %s", bad)
		}
	}

	// Ownership checks: no overlap, no duplicate, no cross-user hardlinks; siblings allowed.
	db := &DB{Version: 1}
	u1, _, err := db.addUser("u1", secret("password-1"), []string{dir1, file1})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.addUser("u2", secret("password-2"), []string{insideFile}); err == nil {
		t.Fatal("expected nested overlap inside u1 dir to fail")
	}
	if _, _, err := db.addUser("u2", secret("password-2"), []string{sharedDir}); err == nil {
		t.Fatal("expected ancestor overlap over u1 paths to fail")
	}
	if _, _, err := db.addUser("u2", secret("password-2"), []string{hardLinkOther}); err == nil {
		t.Fatal("expected hard-linked file conflict to fail")
	}
	// Sibling file in the same shared dir is allowed for u2.
	if _, _, err := db.addUser("u2", secret("password-2"), []string{file2}); err != nil {
		t.Fatalf("expected sibling file for u2 to succeed, got: %v", err)
	}

	// addPaths, replacePath, setPaths, removePaths (including deleted path).
	n, err := db.addPaths(u1, []string{dir2, file1})
	if err != nil || n != 1 {
		t.Fatalf("addPaths got n=%d err=%v", n, err)
	}
	if err := db.replacePath(u1, dir2, insideFile); err != nil {
		t.Fatalf("replacePath: %v", err)
	}
	if !slices.Equal(u1.Paths, []string{dir1, file1, insideFile}) {
		t.Fatalf("unexpected u1.Paths after replacePath: %v", u1.Paths)
	}
	if err := db.replacePath(u1, "/nonexistent/path", dir2); err == nil {
		t.Fatal("expected replacePath of unowned path to fail")
	}
	if err := db.setPaths(u1, []string{dir1, dir2}); err != nil {
		t.Fatalf("setPaths: %v", err)
	}
	if !slices.Equal(u1.Paths, []string{dir1, dir2}) {
		t.Fatalf("unexpected u1.Paths after setPaths: %v", u1.Paths)
	}

	// Remove a path even after deleting it from disk.
	if err := os.RemoveAll(dir2); err != nil {
		t.Fatal(err)
	}
	rem, err := db.removePaths(u1, []string{dir2})
	if err != nil || rem != 1 {
		t.Fatalf("removePaths deleted dir got rem=%d err=%v", rem, err)
	}
	if !slices.Equal(u1.Paths, []string{dir1}) {
		t.Fatalf("unexpected u1.Paths after removePaths: %v", u1.Paths)
	}
	rem, err = db.removePaths(u1, []string{dir1})
	if err != nil || rem != 1 || len(u1.Paths) != 0 {
		t.Fatalf("removing last path failed: rem=%d err=%v paths=%v", rem, err, u1.Paths)
	}
}

func TestBPFSpecAndSocketPasswdRecover(t *testing.T) {
	// Ensure embedded eBPF ELF compiles/loads cleanly as a CollectionSpec.
	spec, err := LoadProtector()
	if err != nil {
		t.Fatalf("LoadProtector: %v", err)
	}
	for _, prog := range []string{"guard_file_open", "guard_rename", "guard_link", "on_fork", "on_exit"} {
		if _, ok := spec.Programs[prog]; !ok {
			t.Fatalf("missing eBPF program %q in spec", prog)
		}
	}

	dir1, _, file1, _ := testMakeFilesAndDirs(t)
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "fsprotect.db")
	sockPath := filepath.Join(tmpDir, "fsprotect.sock")

	db := &DB{Version: 1}
	_, recKey, err := db.addUser("vinod", secret("first-pass-1"), []string{dir1, file1})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.save(dbPath); err != nil {
		t.Fatal(err)
	}

	d := &daemon{
		dbPath:   dbPath,
		dbDir:    tmpDir,
		sockPath: sockPath,
		db:       db,
		stopped:  make(chan struct{}),
	}
	ln, err := listen(sockPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go d.serve(ln)

	// Non-root caller (when test runs as non-root) cannot call root-only ops.
	if os.Geteuid() != 0 {
		resp, err := sendRequest(sockPath, request{Op: "users"})
		if err != nil {
			t.Fatal(err)
		}
		if resp.OK || !strings.Contains(resp.Error, "needs root") {
			t.Fatalf("expected root denial for users op, got %+v", resp)
		}
	}

	// Wrong current password rejected for passwd.
	if _, err := ask(sockPath, request{
		Op:          "passwd",
		User:        "vinod",
		Password:    secret("wrong-pass"),
		NewPassword: secret("second-pass-2"),
	}); err == nil {
		t.Fatal("expected wrong current password to fail")
	}

	// Correct current password changes password and rotates recovery key when requested.
	resp, err := ask(sockPath, request{
		Op:          "passwd",
		User:        "vinod",
		Password:    secret("first-pass-1"),
		NewPassword: secret("second-pass-2"),
		RotateKey:   true,
	})
	if err != nil {
		t.Fatalf("passwd over socket failed: %v", err)
	}
	if resp.RecoveryKey == "" || resp.RecoveryKey == recKey {
		t.Fatalf("expected rotated recovery key, got %q", resp.RecoveryKey)
	}
	rotatedKey := resp.RecoveryKey

	// Old recovery key must no longer work; rotated recovery key must reset password.
	if _, err := ask(sockPath, request{
		Op:          "recover",
		User:        "vinod",
		RecoveryKey: secret(recKey),
		NewPassword: secret("third-pass-3"),
	}); err == nil {
		t.Fatal("expected old recovery key to fail after rotation")
	}
	if _, err := ask(sockPath, request{
		Op:          "recover",
		User:        "vinod",
		RecoveryKey: secret(rotatedKey),
		NewPassword: secret("third-pass-3"),
	}); err != nil {
		t.Fatalf("recover over socket failed: %v", err)
	}

	// Verify persisted DB on disk has the newly recovered password.
	persisted, err := loadDB(dbPath, false)
	if err != nil {
		t.Fatal(err)
	}
	u := persisted.find("vinod")
	if !checkPassword(u, secret("third-pass-3")) || checkPassword(u, secret("second-pass-2")) {
		t.Fatal("persisted DB did not reflect recovered password")
	}

	// Test systemd notify readiness delivery over a unixgram socket.
	notifySock := filepath.Join(tmpDir, "notify.sock")
	nconn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: notifySock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer nconn.Close()
	t.Setenv("NOTIFY_SOCKET", notifySock)
	notifySystemdReady()
	buf := make([]byte, 32)
	n, err := nconn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "READY=1" {
		t.Fatalf("unexpected notify payload %q", string(buf[:n]))
	}
}

func TestCLISubcommandsEndToEnd(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "fsprotect-bin")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	dir1, dir2, file1, file2 := testMakeFilesAndDirs(t)
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "fsprotect.db")
	sockPath := filepath.Join(tmpDir, "nonexistent.sock")

	runCLI := func(stdin string, args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// 1. useradd with folder + file -> prints recovery key.
	out, err := runCLI("userpass1\n",
		"useradd", "-db", dbPath, "-socket", sockPath,
		"-user", "vinod", "-path", dir1, "-file", file1, "-password-stdin",
	)
	if err != nil {
		t.Fatalf("useradd failed: %v\n%s", err, out)
	}
	re := regexp.MustCompile(`[A-Z2-7]{4}(?:-[A-Z2-7]{4}){7}`)
	recKey := re.FindString(out)
	if recKey == "" {
		t.Fatalf("useradd did not print recovery key:\n%s", out)
	}

	// 2. addfile adds file2.
	if out, err := runCLI("", "addfile", "-db", dbPath, "-socket", sockPath, "-user", "vinod", "-file", file2); err != nil {
		t.Fatalf("addfile failed: %v\n%s", err, out)
	}

	// 3. addpath adds dir2.
	if out, err := runCLI("", "addpath", "-db", dbPath, "-socket", sockPath, "-user", "vinod", "-path", dir2); err != nil {
		t.Fatalf("addpath failed: %v\n%s", err, out)
	}

	// 4. rmpath removes file1.
	if out, err := runCLI("", "rmpath", "-db", dbPath, "-socket", sockPath, "-user", "vinod", "-file", file1); err != nil {
		t.Fatalf("rmpath failed: %v\n%s", err, out)
	}

	// 5. updatepath replaces dir2 with file1.
	if out, err := runCLI("", "updatepath", "-db", dbPath, "-socket", sockPath, "-user", "vinod", "-old", dir2, "-new", file1); err != nil {
		t.Fatalf("updatepath -old/-new failed: %v\n%s", err, out)
	}

	// 5b. updatepath full list replacement mode with -path and -file.
	if out, err := runCLI("", "updatepath", "-db", dbPath, "-socket", sockPath, "-user", "vinod", "-path", dir1, "-file", file1+","+file2); err != nil {
		t.Fatalf("updatepath list mode failed: %v\n%s", err, out)
	}

	// 6. users lists vinod with dir1, file1, file2.
	out, err = runCLI("", "users", "-db", dbPath, "-socket", sockPath)
	if err != nil {
		t.Fatalf("users failed: %v\n%s", err, out)
	}
	for _, want := range []string{dir1, file1, file2} {
		if !strings.Contains(out, want) {
			t.Fatalf("users output missing %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, dir2) {
		t.Fatalf("users output still contains removed dir2 %s:\n%s", dir2, out)
	}

	// 7. passwd requires right current password, then updates password.
	if out, err := runCLI("wrongpass\nnewpass123\n", "passwd", "-db", dbPath, "-socket", sockPath, "-user", "vinod", "-password-stdin"); err == nil {
		t.Fatalf("expected passwd with wrong current password to fail:\n%s", out)
	}
	if out, err := runCLI("userpass1\nnewpass123\n", "passwd", "-db", dbPath, "-socket", sockPath, "-user", "vinod", "-password-stdin"); err != nil {
		t.Fatalf("passwd failed: %v\n%s", err, out)
	}

	// 8. recover with recovery key resets password.
	if out, err := runCLI(recKey+"\nrecovered123\n", "recover", "-db", dbPath, "-socket", sockPath, "-user", "vinod", "-password-stdin"); err != nil {
		t.Fatalf("recover failed: %v\n%s", err, out)
	}
	// Verify recovered password works with passwd.
	if out, err := runCLI("recovered123\nfinalpass123\n", "passwd", "-db", dbPath, "-socket", sockPath, "-user", "vinod", "-password-stdin"); err != nil {
		t.Fatalf("passwd after recover failed: %v\n%s", err, out)
	}

	// 9. Verify service status and embedded systemd unit.
	if out, err := runCLI("", "service", "status", "-unit", filepath.Join(tmpDir, "missing.service"), "-socket", sockPath); err != nil {
		t.Fatalf("service status failed: %v\n%s", err, out)
	} else if !strings.Contains(out, "not installed") || !strings.Contains(out, "not active") {
		t.Fatalf("unexpected service status output:\n%s", out)
	}
	for _, substr := range []string{"Type=notify", "Before=systemd-user-sessions.service", "WantedBy=multi-user.target"} {
		if !strings.Contains(embeddedServiceUnit, substr) {
			t.Fatalf("embeddedServiceUnit missing %q", substr)
		}
	}
}

func TestCLISystemUserCaptureUpsertAndLoginAlias(t *testing.T) {
	sysName, sysUID, ok := detectSystemUser()
	if !ok {
		t.Skip("no current system user detected")
	}

	bin := filepath.Join(t.TempDir(), "fsprotect-bin")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	dir1, _, file1, file2 := testMakeFilesAndDirs(t)
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "fsprotect.db")
	sockPath := filepath.Join(tmpDir, "nonexistent.sock")

	runCLI := func(stdin string, args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Env = slices.DeleteFunc(os.Environ(), func(kv string) bool {
			return strings.HasPrefix(kv, "FSPROTECT_USER=")
		})
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// 1. Omitting -user in useradd captures the system user and binds its Linux UID.
	if out, err := runCLI("syspass123\n",
		"useradd", "-db", dbPath, "-socket", sockPath,
		"-path", dir1, "-password-stdin",
	); err != nil {
		t.Fatalf("auto useradd failed: %v\n%s", err, out)
	}

	db, err := loadDB(dbPath, false)
	if err != nil {
		t.Fatal(err)
	}
	u := db.find(sysName)
	if u == nil || u.UID == nil || *u.UID != sysUID || len(db.Users) != 1 {
		t.Fatalf("captured user = %+v (total users=%d), want name=%q uid=%d", u, len(db.Users), sysName, sysUID)
	}

	// 2. Re-running useradd without -user requires the password and upserts paths without duplicating the user.
	if out, err := runCLI("wrongpass1\n",
		"useradd", "-db", dbPath, "-socket", sockPath,
		"-file", file1, "-password-stdin",
	); err == nil {
		t.Fatalf("expected upsert with wrong password to fail:\n%s", out)
	}
	if out, err := runCLI("syspass123\n",
		"useradd", "-db", dbPath, "-socket", sockPath,
		"-file", file1, "-allow", "read", "-password-stdin",
	); err != nil {
		t.Fatalf("useradd upsert failed: %v\n%s", err, out)
	}

	db, err = loadDB(dbPath, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Users) != 1 {
		t.Fatalf("expected deduplicated 1 user, got %d", len(db.Users))
	}
	u = db.find(sysName)
	if !slices.Contains(u.Paths, dir1) || !slices.Contains(u.Paths, file1) || u.Access[file1] != "read" {
		t.Fatalf("upserted paths=%v access=%v", u.Paths, u.Access)
	}

	// 3. users output shows the bound UID; addfile & passwd omit -user cleanly.
	out, err := runCLI("", "users", "-db", dbPath, "-socket", sockPath)
	if err != nil {
		t.Fatalf("users failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, sysName) || !strings.Contains(out, file1) || !strings.Contains(out, "(uid ") {
		t.Fatalf("unexpected users output:\n%s", out)
	}
	if out, err := runCLI("", "addfile", "-db", dbPath, "-socket", sockPath, "-file", file2); err != nil {
		t.Fatalf("addfile without -user failed: %v\n%s", err, out)
	}
	if out, err := runCLI("syspass123\nsyspass456\n", "passwd", "-db", dbPath, "-socket", sockPath, "-password-stdin"); err != nil {
		t.Fatalf("passwd without -user failed: %v\n%s", err, out)
	}

	// 4. "-login" without -user authenticates against the daemon, verifies UID, and unlocks with the child PID.
	if os.Geteuid() == 0 {
		return
	}
	e := newFeatureEnv(t)
	e.ok("seed bound user", e.asRoot(request{
		Op: "useradd", User: sysName, UID: &sysUID, Password: secret("loginpass1"), Paths: []string{dir1},
	}))
	cmd := exec.Command(bin, "-login", "-socket", e.d.sockPath, "-password-stdin", "--",
		"/bin/sh", "-c", `printf '%s:%s' "$FSPROTECT_USER" "$$"`)
	cmd.Stdin = strings.NewReader("loginpass1\n")
	loginOut, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("-login failed: %v\n%s", err, loginOut)
	}
	wantOut := sysName + ":" + strconv.Itoa(cmd.Process.Pid)
	if string(loginOut) != wantOut {
		t.Fatalf("-login output = %q, want %q (exec PID mismatch)", string(loginOut), wantOut)
	}
	if id, ok := e.sessions.get(uint32(cmd.Process.Pid)); !ok || id != 0 {
		t.Fatalf("expected daemon session for exec pid %d, got (%d, %v)", cmd.Process.Pid, id, ok)
	}
}
