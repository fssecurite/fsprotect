package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// Must match protector.bpf.c.
const (
	noSession          = 0xffffffff
	reasonTooDeep      = 2
	reasonDisconnected = 4
	reasonMapFull      = 5
	reasonAllowed      = 6

	actRawDisk   = 11
	actKill      = 12
	actPtrace    = 13
	actBPF       = 14
	actUnmount   = 15
	actPinLookup = 16

	actSessionSignal = 19
	actRlimit        = 20
	actBPFLoad       = 21
	actMovedIn       = 22
	actService       = 23

	objProg = 1
	objMap  = 2
	objLink = 3
)

const (
	bpffsRoot      = "/sys/fs/bpf"
	pinDirPath     = bpffsRoot + "/fsprotect"
	defaultLogDir  = "/var/log/fsprotect"
	defaultLogPath = defaultLogDir + "/fsprotect.log"
)

// Socket limits. Any local user may connect, so one user must not be able to
// crowd out everyone else's logins (root's commands are never limited).
const (
	maxConns       = 64               // open connections from non-root users
	maxConnsPerUID = 4                // ... and from any one of them
	requestTimeout = 10 * time.Second // to send the request, and to take the reply
)

var actionNames = map[uint8]string{
	1: "open", 2: "unlink", 3: "rename", 4: "setattr", 5: "create",
	6: "mkdir", 7: "rmdir", 8: "link", 9: "symlink", 10: "mknod",
	17: "mount", 18: "connect",
}

var reasonNames = map[uint8]string{
	reasonTooDeep:      "path-too-deep",
	reasonDisconnected: "opened-by-handle",
	reasonMapFull:      "protected-inodes-map-full",
}

var objKinds = map[uint64]string{objProg: "program", objMap: "map", objLink: "link"}

// request and response are the JSON messages on the daemon's unix socket.
type request struct {
	Op          string       `json:"op"` // login, logout, passwd, recover, users, useradd, userdel, addpath, rmpath, updatepath, reload, stop
	User        string       `json:"user,omitempty"`
	UID         *uint32      `json:"uid,omitempty"`
	AllApps     bool         `json:"all_apps,omitempty"`    // login: unlock for all processes running as caller's Linux UID
	ForSeconds  int64        `json:"for_seconds,omitempty"` // login -all-apps: lock again after this long (0: until logout)
	Password    secret       `json:"password,omitempty"`
	NewPassword secret       `json:"new_password,omitempty"`
	RecoveryKey secret       `json:"recovery_key,omitempty"`
	OldPath     string       `json:"old_path,omitempty"`
	NewPath     string       `json:"new_path,omitempty"`
	Paths       []string     `json:"paths,omitempty"`
	RotateKey   bool         `json:"rotate_key,omitempty"`
	Access      string       `json:"access,omitempty"`      // useradd, addpath, updatepath: none, read, write, create, delete, all
	Apps        []string     `json:"apps,omitempty"`        // useradd, addpath, updatepath: executable allowlist for -allow
	ClearApps   bool         `json:"clear_apps,omitempty"`  // clear per-path executable allowlist
	AllowUsers  []string     `json:"allow_users,omitempty"` // useradd, addpath, updatepath: Linux user/UID allowlist for -allow
	ClearUsers  bool         `json:"clear_users,omitempty"` // clear per-path Linux user allowlist
	Creds       []credential `json:"creds,omitempty"`       // stop: every user's password
}

type credential struct {
	User     string `json:"user"`
	Password secret `json:"password"`
}

// wipe erases every secret in r.
func (r *request) wipe() {
	r.Password.wipe()
	r.NewPassword.wipe()
	r.RecoveryKey.wipe()
	for _, c := range r.Creds {
		c.Password.wipe()
	}
}

type response struct {
	OK          bool       `json:"ok"`
	Error       string     `json:"error,omitempty"`
	Users       []userInfo `json:"users,omitempty"`
	RecoveryKey string     `json:"recovery_key,omitempty"`
}

type userInfo struct {
	ID         uint32              `json:"id"`
	Name       string              `json:"name"`
	UID        *uint32             `json:"uid,omitempty"`
	Paths      []string            `json:"paths"`
	Access     map[string]string   `json:"access,omitempty"`      // what others may do, for paths that allow anything
	Apps       map[string][]string `json:"apps,omitempty"`        // optional executable allowlist per path
	AllowUsers map[string][]uint32 `json:"allow_users,omitempty"` // optional Linux UID allowlist per path
}

var errAuth = errors.New("authentication failed")

type daemon struct {
	dbPath, dbDir, pinDir, sockPath string
	allowRawDisk                    bool
	logAll                          bool
	bootRoot                        string // where to look for the boot service ("" in tests: don't)
	repeatWindow                    time.Duration

	objs       ProtectorObjects
	maps       daemonMaps // the maps of objs that change after start-up
	loaded     bool
	links      []link.Link
	pinDirMade bool

	// changeMu serializes db changes and rule updates, and is held across
	// folder scans. mu only guards the db pointer: a DB is never modified
	// once current, so readers take mu briefly and never wait for a scan.
	changeMu sync.Mutex
	derived  map[rootRef]rootState // inodes each root has protected; guarded by changeMu
	retired  map[uint32]bool       // ids of users deleted since start, not reused until restart; guarded by changeMu
	mu       sync.RWMutex
	db       *DB

	auth     uidLocks           // one password check at a time per caller uid
	names    keyedLocks[string] // ... and per user name checked
	conns    connLimiter        // open connections per caller uid
	uidMapMu sync.Mutex         // serializes read-modify-write on unlockedUIDs and unlockDeadlines
	// unlockDeadlines: uid -> vault user id -> boot-clock ns when that
	// all-apps unlock ends (0: until logout). Guarded by uidMapMu.
	unlockDeadlines map[uint32]map[uint32]uint64
	rescan          chan struct{} // a folder was moved into a vault: rescan soon

	handlers sync.WaitGroup // requests being handled

	stopOnce sync.Once
	stopped  chan struct{}
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	dbPath := fs.String("db", defaultDB, "user database file (its folder is locked while the daemon runs)")
	sockPath := fs.String("socket", defaultSocket, "unix socket for logins and user management")
	logPath := fs.String("log", defaultLogPath, "append logs to this file (empty disables file logging)")
	logAll := fs.Bool("log-all", true, "log all attempts (allowed and blocked) on protected paths; -log-all=false logs only blocked/tamper events")
	allowRawDisk := fs.Bool("allow-raw-disk", false, "let root read the disks under protected folders directly (weakens protection)")
	repeatWindow := fs.Duration("log-repeats", time.Minute, "fold identical log lines within this window into one summary line (0 logs every event)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: sudo fsprotect run [-db FILE] [-socket PATH] [-log FILE] [-log-all=true|false] [-log-repeats DURATION] [-allow-raw-disk]")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	if os.Geteuid() != 0 {
		return errors.New("run needs root: sudo fsprotect run")
	}
	// The hooks see host PIDs; SO_PEERCRED and getpid() inside a container's
	// PID namespace don't, and a session would go to the wrong process.
	if pids, err := nsPIDs(); err == nil && len(pids) > 1 {
		return errors.New("run the daemon in the host's PID namespace, not inside a container")
	}
	if *logPath != "" {
		w, closeLogs, err := openAuditLogs(*logPath, os.Stderr)
		if err != nil {
			return err
		}
		defer closeLogs()
		log.SetOutput(w)
	}

	absDB, err := filepath.Abs(*dbPath)
	if err != nil {
		return err
	}
	absSock, err := filepath.Abs(*sockPath)
	if err != nil {
		return err
	}
	db, err := loadDB(absDB, true)
	if err != nil {
		return err
	}
	dbDir := filepath.Dir(absDB)
	if systemDirs[dbDir] {
		return fmt.Errorf("the user db must live in its own folder (default %s): %s would be locked while the daemon runs", filepath.Dir(defaultDB), dbDir)
	}
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		return fmt.Errorf("creating db dir %s: %w", dbDir, err)
	}

	d := &daemon{
		dbPath: absDB, dbDir: dbDir, sockPath: absSock,
		pinDir:       pinDirPath,
		allowRawDisk: *allowRawDisk,
		logAll:       *logAll,
		bootRoot:     "/",
		repeatWindow: *repeatWindow,
		db:           db,
		stopped:      make(chan struct{}),
		rescan:       make(chan struct{}, 1),
	}

	// Claim the socket first so a second daemon fails before touching BPF.
	ln, err := listen(absSock)
	if err != nil {
		return err
	}
	defer os.Remove(absSock)
	defer ln.Close()

	if err := d.start(); err != nil {
		d.teardown()
		return err
	}

	rd, err := ringbuf.NewReader(d.objs.Events)
	if err != nil {
		d.teardown()
		return err
	}
	// Made now, so the first login with an unknown name isn't the one that
	// waits for it (its extra time would tell that the name doesn't exist).
	dummyUser()
	go d.readEvents(rd)
	go d.rescanLoop()
	go d.unlockSweeper()
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		d.serve(ln)
	}()
	notifySystemdReady()

	if len(db.Users) == 0 {
		log.Printf("Protection daemon active with 0 user(s). Add users with: sudo fsprotect useradd -path PATH. Socket: %s", absSock)
	} else {
		log.Printf("Protection active for %d user(s). Logins on %s. Stop only with: sudo fsprotect stop", len(db.Users), absSock)
	}
	d.waitForStop()

	// Nothing may touch the maps once they are closed (their fd numbers could
	// be reused): stop accepting, wait for serve to stop calling handlers.Add,
	// let in-flight handlers finish, and hold both locks across teardown.
	ln.Close()
	<-serveDone
	d.handlers.Wait()
	d.changeMu.Lock()
	d.uidMapMu.Lock()
	rd.Close()
	d.teardown()
	log.Println("Protection removed; daemon stopped.")
	return nil
}

// waitForStop returns once every user has authorized a stop. Signals that
// still reach the daemon (only the kernel's own, like terminal keys) cannot
// end it; SIGHUP rescans the folders.
func (d *daemon) waitForStop() {
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT,
		syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU, syscall.SIGPIPE,
		syscall.SIGUSR1, syscall.SIGUSR2)
	defer signal.Stop(sigs)
	for {
		select {
		case s := <-sigs:
			switch s {
			case syscall.SIGHUP:
				if err := d.reload(); err != nil {
					log.Printf("reload failed, keeping previous rules: %v", err)
				}
			case syscall.SIGPIPE:
			default:
				log.Printf("ignoring %v: protection can only be stopped with 'sudo fsprotect stop' and every user's password", s)
			}
		case <-d.stopped:
			return
		}
	}
}

// nsPIDs lists this process's PID in each PID namespace it is in, outermost
// first (the NSpid line of /proc/self/status).
func nsPIDs() ([]string, error) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "NSpid:"); ok {
			return strings.Fields(v), nil
		}
	}
	return nil, errors.New("no NSpid in /proc/self/status")
}

func (d *daemon) requestStop() { d.stopOnce.Do(func() { close(d.stopped) }) }

// hostMntNSInum returns the inode number of this process's mount namespace
// (from /proc/self/ns/mnt), or 0 if it cannot be read.
func hostMntNSInum() uint32 {
	link, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		return 0
	}
	return parseNSInum(link)
}

func parseNSInum(link string) uint32 {
	v, ok := strings.CutPrefix(link, "mnt:[")
	if !ok {
		return 0
	}
	v, ok = strings.CutSuffix(v, "]")
	if !ok {
		return 0
	}
	n, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

// load sets spec's constants (where this kernel keeps each hook argument,
// and the pin folder's inode) and loads its programs and maps into d.objs.
func (d *daemon) load(spec *ebpf.CollectionSpec, args map[string]uint32, pin ProtectorInodeKey) error {
	logAllVal := uint32(0)
	if d.logAll {
		logAllVal = 1
	}
	consts := map[string]any{
		"pin_dev":          pin.Dev,
		"pin_ino":          pin.Ino,
		"host_mnt_ns_inum": hostMntNSInum(),
		"log_all_access":   logAllVal,
	}
	for name, pos := range args {
		consts[name] = pos
	}
	for name, val := range consts {
		v, ok := spec.Variables[name]
		if !ok {
			return fmt.Errorf("the kernel guard has no constant %s", name)
		}
		if err := v.Set(val); err != nil {
			return fmt.Errorf("setting %s: %w", name, err)
		}
	}
	return spec.LoadAndAssign(&d.objs, nil)
}

// loadLegacy loads the bounded-loop build, for a kernel that refused the
// bpf_loop one.
func (d *daemon) loadLegacy(pin ProtectorInodeKey) error {
	spec, err := LoadProtectorLegacy()
	if err != nil {
		return err
	}
	kr := checkKernel(spec)
	if err := kr.err(); err != nil {
		return err
	}
	return d.load(spec, kr.args, pin)
}

// start loads the BPF objects, fills every map and attaches and pins every
// hook. On error the caller runs teardown.
func (d *daemon) start() error {
	// Before touching anything: select the compatible eBPF build for this
	// kernel, verify requirements, and locate hook arguments.
	spec, kr, legacy, err := selectKernelSpec()
	if err != nil {
		return err
	}
	if err := kr.err(); err != nil {
		return fmt.Errorf("%w\n(run \"fsprotect check\" for the full report)", err)
	}
	if err := preparePinDir(d.pinDir); err != nil {
		return err
	}
	d.pinDirMade = true

	mounts, err := readMounts()
	if err != nil {
		return err
	}
	pinKey, err := inodeKeyFor(d.pinDir, mounts, true)
	if err != nil {
		return err
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return err
	}
	err = d.load(spec, kr.args, pinKey)
	var ve *ebpf.VerifierError
	if err != nil && !legacy && (errors.Is(err, ebpf.ErrNotSupported) || errors.As(err, &ve)) {
		// Some kernels refuse what their BTF says they support: fall back
		// to the bounded walk rather than leave the folders unprotected.
		log.Printf("the full-depth build could not load (%v); trying the bounded-loop build", err)
		legacy, err = true, d.loadLegacy(pinKey)
	}
	if err != nil {
		if errors.As(err, &ve) {
			log.Printf("kernel's refusal details:\n%+v", ve)
		}
		return fmt.Errorf("loading kernel guard objects: %w", err)
	}
	d.loaded = true
	walk := "full-depth loop, up to 256 folder levels"
	if legacy {
		walk = "bounded loop, up to 48 folder levels"
	}
	log.Printf("kernel %s (%s): %d hooks loaded; folder walk: %s", kr.release, kr.machine, len(spec.Programs), walk)
	d.maps = bpfMaps(&d.objs)

	if err := d.objs.AllowedPids.Put(uint32(os.Getpid()), uint8(1)); err != nil {
		return err
	}

	chain, err := mountChain(bpffsRoot, mounts)
	if err != nil {
		return fmt.Errorf("finding the mounts above %s: %w", bpffsRoot, err)
	}
	for _, id := range chain {
		if err := d.objs.GuardedMounts.Put(uint32(id), uint8(1)); err != nil {
			return err
		}
	}
	mps, err := mountpointKeys(chain, mounts)
	if err != nil {
		log.Printf("warning: %v; copies of the guard's filesystem in other mount namespaces are not guarded against unmounting", err)
	}
	for _, k := range mps {
		if err := d.objs.GuardedMountpoints.Put(k, uint8(1)); err != nil {
			return err
		}
	}

	d.changeMu.Lock()
	err = d.applyRules(d.snapshot(), nil, 0)
	d.changeMu.Unlock()
	if err != nil {
		return err
	}
	if err := d.guardObjects(); err != nil {
		return err
	}
	if err := d.attach(); err != nil {
		return err
	}
	if err := os.WriteFile("/proc/self/oom_score_adj", []byte("-1000\n"), 0); err != nil {
		log.Printf("warning: could not exempt the daemon from the OOM killer: %v", err)
	}
	return nil
}

// preparePinDir makes sure bpffs is mounted and creates an empty pin folder.
// An existing folder we can't read means pins from an earlier daemon still
// guard the system; nothing can take those over.
func preparePinDir(dir string) error {
	var sfs unix.Statfs_t
	if err := unix.Statfs(bpffsRoot, &sfs); err != nil {
		return fmt.Errorf("checking %s: %w", bpffsRoot, err)
	}
	if sfs.Type != unix.BPF_FS_MAGIC {
		if err := unix.Mount("bpf", bpffsRoot, "bpf", 0, "mode=0700"); err != nil {
			return fmt.Errorf("mounting the kernel object filesystem on %s: %w", bpffsRoot, err)
		}
	}

	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case errors.Is(err, fs.ErrPermission):
		return errors.New("protection from an earlier fsprotect daemon is still active (that daemon was killed). " +
			"It cannot be taken over: folders stay locked until the machine reboots")
	case err != nil:
		return err
	default:
		// Leftovers from a daemon that died before it was fully up.
		for _, e := range entries {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return fmt.Errorf("removing stale pin %s: %w (reboot to clear it)", e.Name(), err)
			}
		}
		if err := os.Remove(dir); err != nil {
			return err
		}
	}
	return os.Mkdir(dir, 0o700)
}

// guardObjects records the ids of the daemon's programs and maps so the
// guard_bpf hook refuses to hand them to anyone else.
func (d *daemon) guardObjects() error {
	var errs []error
	eachField(&d.objs.ProtectorPrograms, func(p *ebpf.Program) {
		info, err := p.Info()
		if err != nil {
			errs = append(errs, err)
			return
		}
		if id, ok := info.ID(); ok {
			errs = append(errs, d.objs.GuardedObjects.Put(ProtectorObjKey{Kind: objProg, Id: uint32(id)}, uint8(1)))
		}
	})
	eachField(&d.objs.ProtectorMaps, func(m *ebpf.Map) {
		info, err := m.Info()
		if err != nil {
			errs = append(errs, err)
			return
		}
		if id, ok := info.ID(); ok {
			errs = append(errs, d.objs.GuardedObjects.Put(ProtectorObjKey{Kind: objMap, Id: uint32(id)}, uint8(1)))
		}
	})
	return errors.Join(errs...)
}

func eachField[T any](structPtr any, fn func(T)) {
	v := reflect.ValueOf(structPtr).Elem()
	for i := 0; i < v.NumField(); i++ {
		if f, ok := v.Field(i).Interface().(T); ok {
			fn(f)
		}
	}
}

// hook is one program and the LSM hook or tracepoint it attaches to.
type hook struct {
	prog *ebpf.Program
	name string
	lsm  bool
}

// hooks lists every program, in the order they are attached.
func (d *daemon) hooks() []hook {
	return []hook{
		// Session tracking first, so no fork is missed once the guards are live.
		{d.objs.OnFork, "sched_process_fork", false},
		{d.objs.OnExit, "sched_process_exit", false},
		// Forgetting deleted inodes, so their reused numbers lock nothing.
		{d.objs.ForgetInode, "inode_free_security", true},
		// Self-protection next.
		{d.objs.GuardKill, "task_kill", true},
		{d.objs.GuardSetrlimit, "task_setrlimit", true},
		{d.objs.GuardPtrace, "ptrace_access_check", true},
		{d.objs.GuardBpf, "bpf", true},
		{d.objs.GuardPermission, "inode_permission", true},
		{d.objs.GuardUmount, "sb_umount", true},
		// File guards.
		{d.objs.GuardFileOpen, "file_open", true},
		{d.objs.GuardUnlink, "inode_unlink", true},
		{d.objs.GuardRmdir, "inode_rmdir", true},
		{d.objs.GuardRename, "inode_rename", true},
		{d.objs.GuardSetattr, "inode_setattr", true},
		{d.objs.GuardCreate, "inode_create", true},
		{d.objs.GuardMkdir, "inode_mkdir", true},
		{d.objs.GuardLink, "inode_link", true},
		{d.objs.GuardSymlink, "inode_symlink", true},
		{d.objs.GuardMknod, "inode_mknod", true},
		{d.objs.GuardMount, "sb_mount", true},
		{d.objs.GuardMoveMount, "move_mount", true},
		{d.objs.GuardUnixConnect, "unix_stream_connect", true},
		{d.objs.GuardUnixSend, "unix_may_send", true},
	}
}

// attach attaches every hook and pins its link in the pin folder, so the
// hooks stay attached even if the daemon process dies.
func (d *daemon) attach() error {
	hooks := d.hooks()
	for _, h := range hooks {
		var l link.Link
		var err error
		if h.lsm {
			l, err = link.AttachLSM(link.LSMOptions{Program: h.prog})
		} else {
			l, err = link.AttachTracing(link.TracingOptions{Program: h.prog})
		}
		if err != nil {
			return fmt.Errorf("attach %s: %w", h.name, err)
		}
		d.links = append(d.links, l)
		if err := l.Pin(filepath.Join(d.pinDir, h.name)); err != nil {
			return fmt.Errorf("pin %s: %w", h.name, err)
		}
		// Without its id in guarded_objects anyone could get the link by id
		// and detach it, so a link that can't be identified is an error.
		info, err := l.Info()
		if err != nil {
			return fmt.Errorf("link info %s: %w", h.name, err)
		}
		if info.ID == 0 {
			return fmt.Errorf("link info %s: the kernel reported no link id", h.name)
		}
		if err := d.objs.GuardedObjects.Put(ProtectorObjKey{Kind: objLink, Id: uint32(info.ID)}, uint8(1)); err != nil {
			return err
		}
	}
	log.Printf("attached and pinned %d hooks", len(hooks))
	return nil
}

// teardown detaches every hook and removes the pins. Only reached after an
// authorized stop or a failed start.
func (d *daemon) teardown() {
	for i := len(d.links) - 1; i >= 0; i-- {
		if err := d.links[i].Unpin(); err != nil {
			log.Printf("unpin: %v", err)
		}
		d.links[i].Close()
	}
	d.links = nil
	if d.loaded {
		d.objs.Close()
		d.loaded = false
	}
	if d.pinDirMade {
		os.Remove(d.pinDir)
		d.pinDirMade = false
	}
}

func (d *daemon) snapshot() *DB {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.db
}

func (d *daemon) setDB(db *DB) {
	d.mu.Lock()
	d.db = db
	d.mu.Unlock()
}

// changeKind says what a db change may do to the rules.
type changeKind int

const (
	dbOnly    changeKind = iota // protected paths unchanged (password changes)
	addRules                    // protection may only grow (useradd)
	editRules                   // the owner, with their password, may also remove paths or widen access
)

// update applies edit to a copy of the db, makes the rules match, saves the
// copy and only then makes it current. Changes run one at a time.
func (d *daemon) update(kind changeKind, edit func(*DB) error) error {
	d.changeMu.Lock()
	defer d.changeMu.Unlock()

	cur := d.snapshot()
	next := cur.clone()
	if err := edit(next); err != nil {
		return err
	}
	if kind == dbOnly {
		if err := next.save(d.dbPath); err != nil {
			return err
		}
		d.setDB(next)
		return nil
	}

	var released map[rootRef]bool
	var dropped uint64
	if kind == editRules {
		released = releasedRoots(cur, next)
		dropped = deletedUsers(cur, next)
	}
	derived := d.derived
	restore := func(err error) error {
		// Put back what was removed or widened. Anything added stays
		// protected with its owner's bit, which errs on the safe side.
		d.derived = derived
		if rerr := d.applyRules(cur, nil, 0); rerr != nil {
			log.Printf("restoring previous rules: %v", rerr)
		}
		return err
	}
	if err := d.applyRules(next, released, dropped); err != nil {
		return restore(err)
	}
	if err := next.save(d.dbPath); err != nil {
		return restore(err)
	}
	d.setDB(next)
	d.retire(dropped)
	return nil
}

// retire keeps the ids of deleted users from being handed out again while
// the daemon runs, and ends their sessions. A process forked from one of
// those sessions just now may still carry the id, but no inode has its bit
// any more and no new user will get it until the daemon restarts (which
// starts with empty maps). Caller holds d.changeMu.
func (d *daemon) retire(bits uint64) {
	if bits == 0 {
		return
	}
	if d.retired == nil {
		d.retired = map[uint32]bool{}
	}
	ids := map[uint32]bool{}
	for id := uint32(0); id < maxVaultUsers; id++ {
		if bits&(1<<id) != 0 {
			d.retired[id], ids[id] = true, true
		}
	}
	sessions, err := d.maps.sessions.Entries()
	if err != nil {
		log.Printf("warning: ending sessions of deleted users: %v", err)
		return
	}
	ended := 0
	for pid, id := range sessions {
		if ids[id] {
			if err := d.maps.sessions.Delete(pid); err != nil {
				log.Printf("warning: ending session of pid %d: %v", pid, err)
				continue
			}
			ended++
		}
	}
	if ended > 0 {
		log.Printf("ended %d session process(es) of deleted user(s)", ended)
	}
	if d.maps.unlockedUIDs != nil {
		d.uidMapMu.Lock()
		defer d.uidMapMu.Unlock()
		if uids, err := d.maps.unlockedUIDs.Entries(); err == nil {
			for uid, mask := range uids {
				if mask&bits == 0 {
					continue
				}
				if err := d.setUnlock(uid, 0, bits, 0); err != nil {
					log.Printf("warning: clearing all-apps unlock for uid %d: %v", uid, err)
				}
			}
		} else {
			log.Printf("warning: reading all-apps unlocks for deleted users: %v", err)
		}
	}
}

// maxUnlockFor caps login -all-apps -for.
const maxUnlockFor = 31 * 24 * time.Hour

var bootNowWarnOnce sync.Once

// bootNow reads the boot clock, which bpf_ktime_get_boot_ns reads too. It
// keeps counting while the machine sleeps, so "-for 1h" is an hour of real
// time even across a suspend.
func bootNow() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		bootNowWarnOnce.Do(func() {
			log.Printf("warning: CLOCK_BOOTTIME unavailable: %v", err)
		})
		return 0
	}
	return uint64(ts.Nano())
}

// setUnlock changes uid's all-apps unlock: the vault users in add are
// unlocked until deadline (boot-clock ns, 0 for until logout), those in
// remove are locked. It keeps the kernel's bound in unlock_expiry: the latest
// deadline when every unlocked user has one, none otherwise. Caller holds
// uidMapMu.
func (d *daemon) setUnlock(uid uint32, add, remove, deadline uint64) error {
	cur, _, err := d.maps.unlockedUIDs.Lookup(uid)
	if err != nil {
		return err
	}
	next := (cur | add) &^ remove
	dl := make(map[uint32]uint64, len(d.unlockDeadlines[uid])+1)
	for id, t := range d.unlockDeadlines[uid] {
		dl[id] = t
	}
	var until uint64
	bounded := next != 0
	for id := uint32(0); id < maxVaultUsers; id++ {
		bit := uint64(1) << id
		if add&bit != 0 {
			dl[id] = deadline
		}
		if next&bit == 0 {
			delete(dl, id)
			continue
		}
		if dl[id] == 0 {
			bounded = false
		}
		until = max(until, dl[id])
	}

	writeMask := func() error {
		if next == 0 {
			return d.maps.unlockedUIDs.Delete(uid)
		}
		return d.maps.unlockedUIDs.Put(uid, next)
	}
	writeBound := func() error {
		if d.maps.unlockExpiry == nil {
			return nil
		}
		if !bounded {
			return d.maps.unlockExpiry.Delete(uid)
		}
		return d.maps.unlockExpiry.Put(uid, until)
	}
	// Unlocking: the bound goes in first, so the new bits are never open
	// longer than asked. Locking: the bits go first. Commit in-memory
	// deadlines only after the kernel mask update succeeds.
	if add != 0 {
		if err := writeBound(); err != nil {
			return err
		}
		if err := writeMask(); err != nil {
			return err
		}
	} else {
		if err := writeMask(); err != nil {
			return err
		}
		if err := writeBound(); err != nil {
			return err
		}
	}
	if len(dl) == 0 {
		delete(d.unlockDeadlines, uid)
	} else {
		if d.unlockDeadlines == nil {
			d.unlockDeadlines = map[uint32]map[uint32]uint64{}
		}
		d.unlockDeadlines[uid] = dl
	}
	return nil
}

// expireUnlocks locks every all-apps unlock whose time limit is up. The
// kernel already stopped honouring it at the deadline (unlock_expiry);
// this removes it, and ends the limited ones of a uid that also has an
// unlimited one, which the kernel can't bound.
func (d *daemon) expireUnlocks(now uint64) {
	d.uidMapMu.Lock()
	defer d.uidMapMu.Unlock()
	for uid, dl := range d.unlockDeadlines {
		var gone uint64
		for id, t := range dl {
			if t != 0 && now >= t {
				gone |= 1 << id
				log.Printf("[AUTH] all-apps unlock of user %s for uid %d expired", d.userName(id), uid)
			}
		}
		if gone != 0 {
			if err := d.setUnlock(uid, 0, gone, 0); err != nil {
				log.Printf("warning: locking expired all-apps unlock for uid %d: %v", uid, err)
			}
		}
	}
}

// unlockSweeper runs expireUnlocks every second until stop.
func (d *daemon) unlockSweeper() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			d.expireUnlocks(bootNow())
		case <-d.stopped:
			return
		}
	}
}

// retiredIDs lists the ids retire reserved. Caller holds d.changeMu.
func (d *daemon) retiredIDs() []uint32 {
	var out []uint32
	for id := range d.retired {
		out = append(out, id)
	}
	return out
}

// reload rescans the protected paths, for hard links and mounts added since
// the last scan. It only ever adds protection. It doesn't read the db file:
// while the daemon runs, every change goes through it, and the copy in
// memory is the one that counts (a file changed behind its back, through a
// hard link made while it was down, say, must not swap in other hashes).
func (d *daemon) reload() error {
	d.changeMu.Lock()
	defer d.changeMu.Unlock()
	db := d.snapshot()
	if err := d.applyRules(db, nil, 0); err != nil {
		return err
	}
	log.Printf("rescanned the protected paths of %d user(s)", len(db.Users))
	return nil
}

// rescanSoon asks for a rescan; requests made while one is pending merge.
func (d *daemon) rescanSoon() {
	select {
	case d.rescan <- struct{}{}:
	default:
	}
}

// rescanLoop runs the rescans rescanSoon asks for, after a short pause so a
// burst of moves needs one scan.
//
// Moves are made by the owner's session, or by anyone a path allows to
// create. So a stream of them can't keep the daemon rescanning everything,
// rescans start at least rescanGap apart; requests made meanwhile are
// covered by the next one.
func (d *daemon) rescanLoop() {
	var last time.Time
	for {
		select {
		case <-d.rescan:
		case <-d.stopped:
			return
		}
		wait := max(time.Second, time.Until(last.Add(rescanGap)))
		select {
		case <-time.After(wait):
		case <-d.stopped:
			return
		}
		select { // a request from the wait: this scan covers it
		case <-d.rescan:
		default:
		}
		last = time.Now()
		if err := d.reload(); err != nil {
			log.Printf("rescan failed, keeping previous rules: %v", err)
		}
	}
}

// rescanGap is the least time between two rescans asked for by moves.
const rescanGap = 10 * time.Second

func (d *daemon) userName(id uint32) string {
	if u := d.snapshot().findID(id); u != nil {
		return u.Name
	}
	return fmt.Sprintf("id%d", id)
}

func (d *daemon) readEvents(rd *ringbuf.Reader) {
	f := &eventFolder{window: d.repeatWindow}
	lastFlush := time.Now()
	journaldSeen := false
	var rec ringbuf.Record
	var ev ProtectorAuditEvent
	for {
		// Wake up now and then even when nothing happens, to report folded repeats.
		rd.SetDeadline(time.Now().Add(5 * time.Second))
		err := rd.ReadInto(&rec)
		now := time.Now()
		if now.Sub(lastFlush) >= 5*time.Second {
			f.flush(now, false)
			lastFlush = now
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				f.flush(now, true)
				return
			}
			log.Printf("ringbuf read error: %v", err)
			continue
		}
		if _, err := binary.Decode(rec.RawSample, binary.NativeEndian, &ev); err != nil {
			log.Printf("parse error: %v (raw len=%d)", err, len(rec.RawSample))
			continue
		}
		if ev.Action == actMovedIn {
			f.log(fmt.Sprintf("folder %q moved into a protected folder; rescanning for hard links", cstr(ev.Name[:])), now)
			d.rescanSoon()
			continue
		}
		if ev.Action == actPtrace && ev.Uid == 0 && isJournald("/proc", ev.Pid) {
			if !journaldSeen {
				journaldSeen = true
				log.Printf("systemd's journal service (pid %d) looks up the programs it logs; refused for guarded ones, and not logged again", ev.Pid)
			}
			continue
		}
		f.log(d.formatEvent(&ev), now)
	}
}

// isJournald reports whether pid is systemd's journal service. It looks at
// the program file and the systemd service the process runs in, never at its
// name, which any process can choose.
func isJournald(proc string, pid uint32) bool {
	dir := filepath.Join(proc, strconv.FormatUint(uint64(pid), 10))
	exe, err := os.Readlink(filepath.Join(dir, "exe"))
	if err != nil || (exe != "/usr/lib/systemd/systemd-journald" && exe != "/lib/systemd/systemd-journald") {
		return false
	}
	cg, err := os.ReadFile(filepath.Join(dir, "cgroup"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(cg), "\n") {
		if strings.HasSuffix(line, ":/system.slice/systemd-journald.service") {
			return true
		}
	}
	return false
}

// maxFolded bounds how many distinct lines eventFolder tracks at once. A
// process that makes every event unique (new names, new PIDs) could
// otherwise grow its memory, and the log, without limit.
const maxFolded = 1024

// eventFolder folds identical log lines. A program that keeps retrying (an
// editor's file watcher polling a protected folder, say) would otherwise
// flood the log with the same line many times a second. The first occurrence
// is logged at once; repeats are counted and reported as one summary line per
// window for as long as they continue. A line that stops repeating for a
// whole window is forgotten, so its next occurrence is logged in full again.
// While maxFolded lines are being tracked, new ones are only counted.
type eventFolder struct {
	window time.Duration // 0 logs every event
	seen   map[string]*folded

	dropped      int // new lines not logged because seen was full
	droppedSince time.Time
}

type folded struct {
	since      time.Time
	suppressed int
}

func (f *eventFolder) log(msg string, now time.Time) {
	if f.window <= 0 {
		log.Print(msg)
		return
	}
	if f.seen == nil {
		f.seen = map[string]*folded{}
	}
	e, ok := f.seen[msg]
	if ok && now.Sub(e.since) >= f.window {
		e, ok = f.endWindow(msg, e, now)
	}
	if ok {
		e.suppressed++
		return
	}
	if len(f.seen) >= maxFolded {
		if f.dropped == 0 {
			f.droppedSince = now
		}
		f.dropped++
		return
	}
	f.seen[msg] = &folded{since: now}
	log.Print(msg)
}

// endWindow reports a finished window. A line that repeated starts a new
// quiet window (repeats keep being counted); one that didn't is forgotten.
func (f *eventFolder) endWindow(msg string, e *folded, now time.Time) (*folded, bool) {
	if e.suppressed == 0 {
		delete(f.seen, msg)
		return nil, false
	}
	f.report(msg, e, now)
	next := &folded{since: now}
	f.seen[msg] = next
	return next, true
}

// flush ends the windows that are over (and reports every pending count when
// the daemon is stopping).
func (f *eventFolder) flush(now time.Time, all bool) {
	for msg, e := range f.seen {
		switch {
		case all:
			f.report(msg, e, now)
			delete(f.seen, msg)
		case now.Sub(e.since) >= f.window:
			f.endWindow(msg, e, now)
		}
	}
	if f.dropped > 0 && (all || now.Sub(f.droppedSince) >= f.window) {
		log.Printf("[BLOCKED] %d more event(s) with other details not logged in the last %s (too many distinct events)",
			f.dropped, now.Sub(f.droppedSince).Round(time.Second))
		f.dropped = 0
	}
}

func (f *eventFolder) report(msg string, e *folded, now time.Time) {
	if e.suppressed > 0 {
		log.Printf("%s (repeated %d more time(s) in the last %s)", msg, e.suppressed, now.Sub(e.since).Round(time.Second))
	}
}

func logTag(line []byte) string {
	i := bytes.IndexByte(line, '[')
	if i < 0 {
		return ""
	}
	rest := line[i:]
	for _, tag := range []string{"[ALLOWED]", "[BLOCKED]", "[TAMPER]", "[AUTH]", "[ADMIN]"} {
		if bytes.HasPrefix(rest, []byte(tag)) {
			return tag
		}
	}
	return ""
}

// auditLogWriter sends every log line to main and also mirrors tagged lines
// into per-category log files under the same directory.
type auditLogWriter struct {
	mu      sync.Mutex
	main    io.Writer
	allowed io.Writer
	blocked io.Writer
	tamper  io.Writer
	actions io.Writer
	errOut  io.Writer // optional stderr for throttled category write warnings
	lastErr time.Time
}

func (w *auditLogWriter) writeCategory(dst io.Writer, label string, p []byte) {
	if dst == nil {
		return
	}
	if _, err := dst.Write(p); err != nil && w.errOut != nil {
		now := time.Now()
		if now.Sub(w.lastErr) >= time.Minute {
			w.lastErr = now
			_, _ = fmt.Fprintf(w.errOut, "fsprotect: writing %s log failed: %v\n", label, err)
		}
	}
}

func (w *auditLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := w.main.Write(p); err != nil {
		return 0, err
	}
	switch logTag(p) {
	case "[ALLOWED]":
		w.writeCategory(w.allowed, "allowed", p)
	case "[BLOCKED]":
		w.writeCategory(w.blocked, "blocked", p)
	case "[TAMPER]":
		w.writeCategory(w.tamper, "tamper", p)
	case "[AUTH]", "[ADMIN]":
		w.writeCategory(w.actions, "actions", p)
	}
	return len(p), nil
}

func openAuditLogs(logPath string, stderr io.Writer) (io.Writer, func(), error) {
	dir := filepath.Dir(logPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("creating log directory %s: %w", dir, err)
	}
	var files []*os.File
	closeAll := func() {
		for _, f := range files {
			_ = f.Close()
		}
	}
	open := func(path string) (*os.File, error) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("opening log file %s: %w", path, err)
		}
		files = append(files, f)
		return f, nil
	}
	mainFile, err := open(logPath)
	if err != nil {
		return nil, nil, err
	}
	allowedFile, err := open(filepath.Join(dir, "allowed.log"))
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	blockedFile, err := open(filepath.Join(dir, "blocked.log"))
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	tamperFile, err := open(filepath.Join(dir, "tamper.log"))
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	actionsFile, err := open(filepath.Join(dir, "actions.log"))
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	var mainOut io.Writer = mainFile
	if stderr != nil {
		mainOut = io.MultiWriter(stderr, mainFile)
	}
	return &auditLogWriter{
		main:    mainOut,
		allowed: allowedFile,
		blocked: blockedFile,
		tamper:  tamperFile,
		actions: actionsFile,
		errOut:  stderr,
	}, closeAll, nil
}

func (d *daemon) formatEvent(ev *ProtectorAuditEvent) string {
	session := "none"
	if ev.SessionUser != noSession {
		session = d.userName(ev.SessionUser)
	}
	who := fmt.Sprintf("pid=%d uid=%d comm=%q session=%s", ev.Pid, ev.Uid, cstr(ev.Comm[:]), session)
	name := cstr(ev.Name[:])

	switch ev.Action {
	case actRawDisk:
		return fmt.Sprintf("[TAMPER] raw disk read device=%q %s", name, who)
	case actKill:
		return fmt.Sprintf("[TAMPER] signal to daemon pid=%d refused, from %s", ev.Target, who)
	case actPtrace:
		return fmt.Sprintf("[TAMPER] ptrace/proc access to pid=%d refused, from %s", ev.Target, who)
	case actBPF:
		return fmt.Sprintf("[TAMPER] open of fsprotect's kernel %s id=%d refused, from %s",
			objKinds[ev.Target>>32], uint32(ev.Target), who)
	case actUnmount:
		return fmt.Sprintf("[TAMPER] unmount of mount id=%d (%q) refused, from %s", ev.Target, name, who)
	case actPinLookup:
		return fmt.Sprintf("[TAMPER] lookup in pin folder refused, from %s", who)
	case actSessionSignal:
		return fmt.Sprintf("[TAMPER] core-dumping signal %d to logged-in pid=%d refused, from %s", ev.Target>>32, uint32(ev.Target), who)
	case actRlimit:
		return fmt.Sprintf("[TAMPER] change of resource limits of pid=%d refused, from %s", ev.Target, who)
	case actService:
		return fmt.Sprintf("[TAMPER] change to the fsprotect boot service (%q) refused, from %s", name, who)
	case actBPFLoad:
		return fmt.Sprintf("[TAMPER] loading a kernel program onto the guard's own hook (id %d) refused, from %s", ev.Target, who)
	}

	action, ok := actionNames[ev.Action]
	if !ok {
		action = fmt.Sprintf("action%d", ev.Action)
	}
	if ev.Reason == reasonAllowed {
		return fmt.Sprintf("[ALLOWED] %s name=%q ino=%d %s", action, name, ev.Target, who)
	}
	extra := ""
	if r, ok := reasonNames[ev.Reason]; ok {
		extra = " reason=" + r
	}
	return fmt.Sprintf("[BLOCKED] %s name=%q ino=%d %s%s", action, name, ev.Target, who, extra)
}

func cstr[T int8 | uint8](b []T) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		out = append(out, byte(c))
	}
	return string(out)
}

// listen opens the socket. Any local user may connect to log in; the password
// decides. A live socket means another daemon is running.
func listen(path string) (*net.UnixListener, error) {
	if c, err := net.Dial("unix", path); err == nil {
		c.Close()
		return nil, fmt.Errorf("another fsprotect daemon is already serving %s", path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		if errors.Is(err, os.ErrPermission) {
			return nil, fmt.Errorf("removing stale socket %s: %w (an earlier fsprotect daemon was killed and its hooks still lock it; reboot to clear it)", path, err)
		}
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false) // removed explicitly on exit
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func (d *daemon) serve(ln *net.UnixListener) {
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond) // out of fds, say: don't spin
			continue
		}
		cred, err := peerCred(conn)
		if err != nil {
			log.Printf("peer credentials: %v", err)
			conn.Close()
			continue
		}
		if !d.conns.acquire(cred.Uid) {
			conn.SetWriteDeadline(time.Now().Add(time.Second))
			writeResponse(conn, response{Error: "too many open connections; try again"})
			conn.Close()
			continue
		}
		d.handlers.Add(1)
		go func() {
			defer d.handlers.Done()
			defer d.conns.release(cred.Uid)
			d.handle(conn, cred)
		}()
	}
}

func (d *daemon) handle(conn *net.UnixConn, cred *unix.Ucred) {
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(requestTimeout))
	// The request holds passwords: read it into a buffer of our own (not a
	// decoder's), so it and the secrets decoded from it can be wiped.
	buf := make([]byte, maxRequest)
	defer clear(buf)
	var req request
	defer req.wipe()
	raw, err := readRequest(conn, buf)
	if err == nil {
		err = json.Unmarshal(raw, &req)
	}
	if err != nil {
		conn.SetWriteDeadline(time.Now().Add(requestTimeout))
		writeResponse(conn, response{Error: "bad request"})
		return
	}

	resp := d.safeDispatch(cred, req)
	conn.SetWriteDeadline(time.Now().Add(requestTimeout))
	writeResponse(conn, resp)
	if req.Op == "stop" && resp.OK {
		d.requestStop()
	}
}

func (d *daemon) dispatch(cred *unix.Ucred, req request) response {
	// Anyone may send these, and they log the name: a name no user can have
	// is refused here, so nobody can fill the log with 64 KB names.
	switch req.Op {
	case "login", "logout", "passwd", "recover":
		if req.User != "" && !validName.MatchString(req.User) {
			return response{Error: "invalid user name"}
		}
	}
	switch req.Op {
	case "login":
		return d.opLogin(cred, req)
	case "logout":
		return d.opLogout(cred, req)
	case "passwd":
		return d.opPasswd(cred, req)
	case "recover":
		return d.opRecover(cred, req)
	case "users", "useradd", "userdel", "addpath", "rmpath", "updatepath", "reload", "stop":
	default:
		return response{Error: "unknown op"}
	}
	if cred.Uid != 0 {
		return response{Error: req.Op + " needs root (run it with sudo)"}
	}
	switch req.Op {
	case "users":
		return response{OK: true, Users: d.snapshot().list()}
	case "useradd":
		return d.opUseradd(cred, req)
	case "userdel":
		return d.opUserdel(cred, req)
	case "addpath":
		return d.opAddpath(cred, req)
	case "rmpath":
		return d.opRmpath(cred, req)
	case "updatepath":
		return d.opUpdatepath(cred, req)
	case "reload":
		return errResponse(d.reload())
	default: // stop
		return d.opStop(cred, req)
	}
}

// safeDispatch keeps a bug in one request from ending the daemon: its hooks
// would stay pinned and nobody could log in again until a reboot.
func (d *daemon) safeDispatch(cred *unix.Ucred, req request) (resp response) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("internal error handling %q from pid=%d uid=%d: %v\n%s", req.Op, cred.Pid, cred.Uid, p, debug.Stack())
			resp = response{Error: "internal error"}
		}
	}()
	return d.dispatch(cred, req)
}

// maxRequest bounds one request.
const maxRequest = 64 << 10

// readRequest reads one request (a JSON object ending in a newline, as
// sendRequest writes it, or at the end of the stream) into buf.
func readRequest(conn net.Conn, buf []byte) ([]byte, error) {
	n := 0
	for {
		if i := bytes.IndexByte(buf[:n], '\n'); i >= 0 {
			return buf[:i], nil
		}
		if n == len(buf) {
			return nil, errors.New("request too large")
		}
		m, err := conn.Read(buf[n:])
		n += m
		if errors.Is(err, io.EOF) {
			return buf[:n], nil
		}
		if err != nil {
			return nil, err
		}
	}
}

func errResponse(err error) response {
	if err != nil {
		return response{Error: err.Error()}
	}
	return response{OK: true}
}

// verify checks one password or recovery key. The caller holds its uid's
// auth lock, and a failure costs it an extra second. The hash itself runs
// one at a time per user name, so callers spread over many uids (root, or a
// user's subuid range) still can't guess one user's password in parallel.
func (d *daemon) verify(name string, sec secret, purpose string, cred *unix.Ucred, match func(*User, secret) bool) (*User, bool) {
	u, ok := func() (*User, bool) {
		defer d.names.lock(name)()
		u := d.snapshot().find(name)
		return u, match(u, sec)
	}()
	if ok {
		return u, true
	}
	log.Printf("[AUTH] FAILED %s user=%q pid=%d uid=%d", purpose, name, cred.Pid, cred.Uid)
	time.Sleep(time.Second)
	return nil, false
}

// errChanged: the secret a request was authenticated with was replaced
// before the change could be made.
var errChanged = errors.New("the password or recovery key changed meanwhile; try again")

// sameSecrets reports whether u still has the password and recovery key it
// had when it was authenticated as was. Every change made on the strength of
// a password re-checks this when it runs, so two requests can't both use one
// recovery key, and a password replaced meanwhile authorizes nothing.
func sameSecrets(u, was *User) bool {
	return u != nil && was != nil && u.Hash == was.Hash && u.RecoveryHash == was.RecoveryHash
}

// authenticate checks one secret with the caller's uid lock held, so each
// local user gets one guess at a time without stalling anyone else.
func (d *daemon) authenticate(cred *unix.Ucred, name string, sec secret, purpose string, match func(*User, secret) bool) (*User, error) {
	unlock := d.auth.lock(cred.Uid)
	defer unlock()
	if u, ok := d.verify(name, sec, purpose, cred, match); ok {
		return u, nil
	}
	return nil, errAuth
}

func uidMismatchError(op string, u *User, callerUID uint32) string {
	if u.UID == nil || callerUID == *u.UID {
		return ""
	}
	return fmt.Sprintf("%s refused: user %q belongs to linux uid %d (caller uid is %d)", op, u.Name, *u.UID, callerUID)
}

// opLogin gives the connecting process (found from the socket's
// kernel-verified peer credentials) a session for the user.
func (d *daemon) opLogin(cred *unix.Ucred, req request) response {
	if req.ForSeconds < 0 || req.ForSeconds > int64(maxUnlockFor/time.Second) {
		return response{Error: fmt.Sprintf("time limit must be between 1s and %s", maxUnlockFor)}
	}
	if req.ForSeconds != 0 && !req.AllApps {
		return response{Error: "a time limit (-for) works only with -all-apps; a shell session ends when you exit it"}
	}
	// Hold on to the caller before the slow password check: the session must
	// go to this process, not to one that gets its PID after it exits.
	pidfd, err := unix.PidfdOpen(int(cred.Pid), 0)
	if err != nil {
		return response{Error: "login: the calling process is gone"}
	}
	defer unix.Close(pidfd)

	u, err := d.authenticate(cred, req.User, req.Password, "login", checkPassword)
	if err != nil {
		return errResponse(err)
	}
	if msg := uidMismatchError("login", u, cred.Uid); msg != "" {
		log.Printf("[AUTH] REFUSED login user=%s pid=%d uid=%d: bound to linux uid %d", u.Name, cred.Pid, cred.Uid, *u.UID)
		return response{Error: msg}
	}
	if req.AllApps {
		// Under sudo the caller is uid 0, and an all-apps unlock would open
		// the paths to every root process on the machine. Only a vault user
		// bound to uid 0 may do that on purpose.
		if cred.Uid == 0 && (u.UID == nil || *u.UID != 0) {
			return response{Error: "login -all-apps as root would unlock for every root process; run it as your own Linux user, without sudo"}
		}
		if d.maps.unlockedUIDs == nil {
			return response{Error: "all-apps unlock map is unavailable"}
		}
		var deadline uint64
		limit := "until logout"
		if req.ForSeconds > 0 {
			dur := time.Duration(req.ForSeconds) * time.Second
			deadline = bootNow() + uint64(dur)
			limit = "for " + dur.String()
		}
		err := func() error {
			d.uidMapMu.Lock()
			defer d.uidMapMu.Unlock()
			return d.setUnlock(cred.Uid, uint64(1)<<u.ID, 0, deadline)
		}()
		if err != nil {
			log.Printf("[AUTH] user=%s pid=%d uid=%d: could not enable all-apps unlock: %v", u.Name, cred.Pid, cred.Uid, err)
			return response{Error: "could not enable all-apps unlock"}
		}
		log.Printf("[AUTH] ok (all-apps, %s) user=%s pid=%d uid=%d unlocked=%v", limit, u.Name, cred.Pid, cred.Uid, u.Paths)
		return response{OK: true}
	}
	pid := uint32(cred.Pid)
	if err := d.maps.sessions.Put(pid, u.ID); err != nil {
		log.Printf("[AUTH] user=%s pid=%d: could not create session: %v", u.Name, cred.Pid, err)
		return response{Error: "could not create session"}
	}
	// Checked once the session exists: from then on the hooks keep anyone
	// outside it from attaching, and the process's exit removes the entry.
	if why := d.loginRefusal(pidfd, cred.Pid, u.ID); why != "" {
		if err := d.maps.sessions.Delete(pid); err != nil {
			log.Printf("[AUTH] user=%s pid=%d: removing refused session: %v", u.Name, cred.Pid, err)
		}
		log.Printf("[AUTH] REFUSED login user=%s pid=%d uid=%d: %s", u.Name, cred.Pid, cred.Uid, why)
		return response{Error: "login refused: " + why}
	}
	log.Printf("[AUTH] ok user=%s pid=%d uid=%d unlocked=%v", u.Name, cred.Pid, cred.Uid, u.Paths)
	return response{OK: true}
}

// opLogout removes all-apps unlock(s) for the calling process's Linux UID.
// Locking never requires a password.
func (d *daemon) opLogout(cred *unix.Ucred, req request) response {
	if d.maps.unlockedUIDs == nil {
		return response{Error: "all-apps unlock map is unavailable"}
	}
	d.uidMapMu.Lock()
	defer d.uidMapMu.Unlock()

	// Nothing unlocked: nothing to do, and nothing to log. logout needs no
	// password, so a line per call would let anyone flood the log.
	cur, _, err := d.maps.unlockedUIDs.Lookup(cred.Uid)
	if err != nil {
		return response{Error: "could not lock all-apps unlock: " + err.Error()}
	}
	if cur == 0 {
		return response{OK: true}
	}

	if req.User == "" {
		if err := d.setUnlock(cred.Uid, 0, ^uint64(0), 0); err != nil {
			return response{Error: "could not lock all-apps unlock: " + err.Error()}
		}
		log.Printf("[AUTH] logout (all-apps) uid=%d pid=%d", cred.Uid, cred.Pid)
		return response{OK: true}
	}

	// logout needs no password, so its answer must not tell which vault
	// users exist or which Linux UID they belong to: for a name the caller's
	// UID can't hold an unlock of, there is simply nothing to lock.
	u := d.snapshot().find(req.User)
	if u == nil || uidMismatchError("logout", u, cred.Uid) != "" || cur&(1<<u.ID) == 0 {
		return response{OK: true}
	}
	if err := d.setUnlock(cred.Uid, 0, uint64(1)<<u.ID, 0); err != nil {
		return response{Error: "could not lock all-apps unlock: " + err.Error()}
	}
	log.Printf("[AUTH] logout (all-apps) user=%s uid=%d pid=%d", u.Name, cred.Uid, cred.Pid)
	return response{OK: true}
}

// loginRefusal says why the process logging in must not keep its new
// session, or returns "". It must still be running (pidfd tells, whatever
// happened to its PID), and nobody outside the session may be tracing it:
// a tracer attached before the login would control the session.
func (d *daemon) loginRefusal(pidfd int, pid int32, user uint32) string {
	fds := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	if n, err := unix.Poll(fds, 0); err != nil || n > 0 {
		return "the process exited before its session started"
	}
	tracer, err := procStatusField(pid, "TracerPid")
	if err != nil {
		return "can't read its status: " + err.Error()
	}
	if tracer == 0 {
		return ""
	}
	tgid, err := procStatusField(int32(tracer), "Tgid")
	if err == nil {
		if s, ok, err := d.maps.sessions.Lookup(uint32(tgid)); err == nil && ok && s == user {
			return "" // traced from inside the same session (strace fsprotect login ...)
		}
	}
	return fmt.Sprintf("it is being traced by pid %d, which is outside the session", tracer)
}

// procStatusField reads a numeric field of /proc/<pid>/status.
func procStatusField(pid int32, field string) (int, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, field+":"); ok {
			return strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return 0, fmt.Errorf("no %s in /proc/%d/status", field, pid)
}

// opUseradd adds a user. Root may add users, but a path another user
// already protects can't be claimed, so this never opens anyone's paths.
func (d *daemon) opUseradd(cred *unix.Ucred, req request) response {
	if req.UID != nil && *req.UID == invalidUID {
		return response{Error: fmt.Sprintf("invalid linux uid %d", *req.UID)}
	}
	paths, err := d.checkPaths(req.Paths, req.Access)
	if err != nil {
		return errResponse(err)
	}
	var info userInfo
	var recKey string
	apps, clearApps, err := normalizeApps(req.Apps)
	if err != nil {
		return errResponse(err)
	}
	if req.ClearApps {
		apps, clearApps = nil, true
	}
	allowUsers, clearUsers, err := normalizeAllowUsers(req.AllowUsers)
	if err != nil {
		return errResponse(err)
	}
	if req.ClearUsers {
		allowUsers, clearUsers = nil, true
	}
	err = d.update(addRules, func(db *DB) error {
		if err := db.checkUIDFree(req.User, req.UID); err != nil {
			return err
		}
		u, key, err := db.addUser(req.User, req.Password, paths, d.retiredIDs()...)
		if err != nil {
			return err
		}
		if _, err := db.bindUID(u, req.UID); err != nil {
			return err
		}
		if _, err := u.setAccess(paths, req.Access); err != nil {
			return err
		}
		if _, err := u.setApps(paths, apps, clearApps); err != nil {
			return err
		}
		if _, err := u.setAllowUsers(paths, allowUsers, clearUsers); err != nil {
			return err
		}
		info, recKey = u.info(), key
		return nil
	})
	if err != nil {
		return errResponse(err)
	}
	log.Printf("[ADMIN] added user %s (id %d) protecting %v, by pid=%d", info.Name, info.ID, info.Paths, cred.Pid)
	return response{OK: true, Users: []userInfo{info}, RecoveryKey: recKey}
}

// opUserdel deletes a user: its paths stop being protected, its sessions
// end, and its password and recovery key go. It needs that user's password,
// so root alone can't use it to lift someone's protection.
func (d *daemon) opUserdel(cred *unix.Ucred, req request) response {
	was, err := d.authenticate(cred, req.User, req.Password, "userdel", checkPassword)
	if err != nil {
		return errResponse(err)
	}
	var gone *User
	err = d.update(editRules, func(db *DB) error {
		if !sameSecrets(db.find(req.User), was) {
			return errChanged
		}
		var err error
		gone, err = db.removeUser(req.User)
		return err
	})
	if err != nil {
		return errResponse(err)
	}
	log.Printf("[ADMIN] deleted user %s (id %d), which protected %v, by pid=%d", gone.Name, gone.ID, gone.Paths, cred.Pid)
	return response{OK: true, Users: []userInfo{gone.info()}}
}

// opPasswd changes a user's password after checking their current password.
func (d *daemon) opPasswd(cred *unix.Ucred, req request) response {
	was, err := d.authenticate(cred, req.User, req.Password, "passwd", checkPassword)
	if err != nil {
		return errResponse(err)
	}
	return d.setPassword(cred, was, req.NewPassword, req.RotateKey, "password changed")
}

// opRecover resets a forgotten password after checking the recovery key.
func (d *daemon) opRecover(cred *unix.Ucred, req request) response {
	was, err := d.authenticate(cred, req.User, req.RecoveryKey, "recover", checkRecoveryKey)
	if err != nil {
		return errResponse(err)
	}
	// A recovery key works once: the reset hands out a new one.
	return d.setPassword(cred, was, req.NewPassword, true, "password reset via recovery key")
}

func (d *daemon) setPassword(cred *unix.Ucred, was *User, newPassword secret, rotateKey bool, action string) response {
	user := was.Name
	var recKey string
	err := d.update(dbOnly, func(db *DB) error {
		u := db.find(user)
		if !sameSecrets(u, was) {
			return errChanged
		}
		if err := u.setPassword(newPassword); err != nil {
			return err
		}
		if rotateKey {
			var err error
			recKey, err = u.generateRecoveryKey()
			return err
		}
		return nil
	})
	if err != nil {
		return errResponse(err)
	}
	if rotateKey {
		action += " (recovery key rotated)"
	}
	log.Printf("[ADMIN] %s for user %s, by pid=%d uid=%d", action, user, cred.Pid, cred.Uid)
	return response{OK: true, RecoveryKey: recKey}
}

// ownerEdit changes user req.User's paths after checking their password.
func (d *daemon) ownerEdit(cred *unix.Ucred, req request, kind changeKind, edit func(db *DB, u *User) error) response {
	was, err := d.authenticate(cred, req.User, req.Password, req.Op, checkPassword)
	if err != nil {
		return errResponse(err)
	}
	var info userInfo
	err = d.update(kind, func(db *DB) error {
		u := db.find(req.User)
		if !sameSecrets(u, was) {
			return errChanged
		}
		if err := edit(db, u); err != nil {
			return err
		}
		info = u.info()
		return nil
	})
	if err != nil {
		return errResponse(err)
	}
	log.Printf("[ADMIN] %s: user %s now protects %v (others may: %v), by pid=%d", req.Op, info.Name, info.Paths, info.Access, cred.Pid)
	return response{OK: true, Users: []userInfo{info}}
}

// opAddpath adds folders or files to a user, or (with access) changes what
// paths the user has allow everyone else; it needs that user's password.
func (d *daemon) opAddpath(cred *unix.Ucred, req request) response {
	paths, err := d.checkPaths(req.Paths, req.Access)
	if err != nil {
		return errResponse(err)
	}
	apps, clearApps, err := normalizeApps(req.Apps)
	if err != nil {
		return errResponse(err)
	}
	if req.ClearApps {
		apps, clearApps = nil, true
	}
	allowUsers, clearUsers, err := normalizeAllowUsers(req.AllowUsers)
	if err != nil {
		return errResponse(err)
	}
	if req.ClearUsers {
		allowUsers, clearUsers = nil, true
	}
	return d.ownerEdit(cred, req, editRules, func(db *DB, u *User) error {
		_, err := db.applyAddPaths(u, req.UID, paths, req.Access, apps, clearApps, allowUsers, clearUsers)
		return err
	})
}

// setAccessIfGiven sets paths' access when the request names one; otherwise
// new paths allow nothing and existing ones keep theirs.
func setAccessIfGiven(u *User, paths []string, access string) error {
	if access == "" {
		return nil
	}
	_, err := u.setAccess(paths, access)
	return err
}

// opRmpath removes folders or files from a user; it needs that user's password.
func (d *daemon) opRmpath(cred *unix.Ucred, req request) response {
	if len(req.Paths) == 0 {
		return response{Error: "no paths given"}
	}
	return d.ownerEdit(cred, req, editRules, func(db *DB, u *User) error {
		_, err := db.removePaths(u, req.Paths)
		return err
	})
}

// opUpdatepath replaces one path (old_path, new_path) or all of a user's
// paths (paths); it needs that user's password.
func (d *daemon) opUpdatepath(cred *unix.Ucred, req request) response {
	single := req.OldPath != "" || req.NewPath != ""
	if single && (req.OldPath == "" || req.NewPath == "" || len(req.Paths) > 0) {
		return response{Error: "specify either old_path and new_path, or paths"}
	}
	in := req.Paths
	if single {
		in = []string{req.NewPath}
	}
	paths, err := d.checkPaths(in, req.Access)
	if err != nil {
		return errResponse(err)
	}
	apps, clearApps, err := normalizeApps(req.Apps)
	if err != nil {
		return errResponse(err)
	}
	if req.ClearApps {
		apps, clearApps = nil, true
	}
	allowUsers, clearUsers, err := normalizeAllowUsers(req.AllowUsers)
	if err != nil {
		return errResponse(err)
	}
	if req.ClearUsers {
		allowUsers, clearUsers = nil, true
	}
	return d.ownerEdit(cred, req, editRules, func(db *DB, u *User) error {
		var err error
		if single {
			err = db.replacePath(u, req.OldPath, paths[0])
		} else {
			err = db.setPaths(u, paths)
		}
		if err != nil {
			return err
		}
		if err := setAccessIfGiven(u, paths, req.Access); err != nil {
			return err
		}
		if _, err := u.setApps(paths, apps, clearApps); err != nil {
			return err
		}
		_, err = u.setAllowUsers(paths, allowUsers, clearUsers)
		return err
	})
}

// opStop authorizes a full stop. It needs the password of every user, so
// nobody (root included) can lift protection from someone else's folders.
func (d *daemon) opStop(cred *unix.Ucred, req request) response {
	unlock := d.auth.lock(cred.Uid)
	defer unlock()

	given := map[string]secret{}
	for _, c := range req.Creds {
		given[c.User] = c.Password
	}
	users := d.snapshot().Users
	for _, u := range users {
		pw, ok := given[u.Name]
		if !ok {
			return response{Error: "stopping needs the password of every user; missing " + u.Name}
		}
		if _, ok := d.verify(u.Name, pw, "stop", cred, checkPassword); !ok {
			return errResponse(errAuth)
		}
	}
	log.Printf("[ADMIN] stop authorized with the passwords of all %d user(s), by pid=%d uid=%d", len(users), cred.Pid, cred.Uid)
	return response{OK: true}
}

// checkPaths validates the folders or files and the access a client sent,
// and keeps the paths off the daemon's own state.
func (d *daemon) checkPaths(in []string, access string) ([]string, error) {
	if len(in) == 0 {
		return nil, errors.New("no paths given")
	}
	if _, _, err := parseAccess(access); err != nil {
		return nil, err
	}
	paths, err := normalizePaths(in)
	if err != nil {
		return nil, err
	}
	return paths, refuseOwnFolders(paths, d.dbDir, d.sockPath)
}

// refuseOwnFolders keeps users' paths off fsprotect's own state, which is
// locked to the daemon alone.
func refuseOwnFolders(paths []string, dbDir string, extra ...string) error {
	own := append([]string{dbDir, pinDirPath}, extra...)
	for _, p := range paths {
		for _, o := range own {
			if o != "" && isWithin(p, o) {
				return fmt.Errorf("%s belongs to fsprotect itself and is locked to the daemon", p)
			}
		}
	}
	return nil
}

// keyedLocks hands out one mutex per key, kept only while someone uses it,
// so keys chosen by callers (user names) can't grow it.
type keyedLocks[K comparable] struct {
	mu    sync.Mutex
	locks map[K]*keyedLock
}

type keyedLock struct {
	sync.Mutex
	users int
}

type uidLocks = keyedLocks[uint32]

func (l *keyedLocks[K]) lock(k K) (unlock func()) {
	l.mu.Lock()
	if l.locks == nil {
		l.locks = map[K]*keyedLock{}
	}
	m := l.locks[k]
	if m == nil {
		m = &keyedLock{}
		l.locks[k] = m
	}
	m.users++
	l.mu.Unlock()

	m.Lock()
	return func() {
		m.Unlock()
		l.mu.Lock()
		if m.users--; m.users == 0 {
			delete(l.locks, k)
		}
		l.mu.Unlock()
	}
}

// connLimiter caps open connections from non-root users.
type connLimiter struct {
	mu    sync.Mutex
	total int
	byUID map[uint32]int
}

func (l *connLimiter) acquire(uid uint32) bool {
	if uid == 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxConns || l.byUID[uid] >= maxConnsPerUID {
		return false
	}
	if l.byUID == nil {
		l.byUID = map[uint32]int{}
	}
	l.total++
	l.byUID[uid]++
	return true
}

func (l *connLimiter) release(uid uint32) {
	if uid == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.byUID[uid]--; l.byUID[uid] <= 0 {
		delete(l.byUID, uid)
	}
}

func notifySystemdReady() {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return
	}
	os.Unsetenv("NOTIFY_SOCKET")
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		log.Printf("warning: systemd notify failed: %v", err)
		return
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("READY=1")); err != nil {
		log.Printf("warning: systemd notify write failed: %v", err)
	}
}

func peerCred(conn *net.UnixConn) (*unix.Ucred, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	return cred, credErr
}

func writeResponse(conn net.Conn, r response) {
	json.NewEncoder(conn).Encode(r)
}
