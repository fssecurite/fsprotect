// Command fsprotect locks folders and files with BPF LSM hooks so that only
// processes started from an authenticated "fsprotect login" session can touch
// them, and so that nobody, root included, can switch the guard off without
// the passwords of its users.
package main

// The vendor directory doesn't include bpf2go, so regenerate with:
//   GOFLAGS=-mod=mod go generate
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -I/usr/include" -type audit_event Protector protector.bpf.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -I/usr/include -DLEGACY_WALK" ProtectorLegacy protector.bpf.c

import (
	"bytes"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

//go:embed fsprotect.service
var embeddedServiceUnit string

const (
	defaultDB          = "/etc/fsprotect/fsprotect.db"
	defaultSocket      = "/run/fsprotect.sock"
	defaultServiceBin  = "/usr/local/bin/fsprotect"
	defaultServiceUnit = "/etc/systemd/system/fsprotect.service"
	// Where the deb and rpm packages put the unit (and the binary in /usr/bin).
	packagedServiceUnit = "/usr/lib/systemd/system/fsprotect.service"
)

func usage() {
	fmt.Fprint(os.Stderr, `Usage: fsprotect <command> [flags]

Commands:
  useradd     add a vault user (or add paths to an existing user) with password, recovery key, and paths
  userdel     delete a vault user and stop protecting its paths (needs that user's password)
  passwd      change a user's password (requires current password)
  recover     reset a forgotten password using the user's recovery key
  addpath     add protected folders or files to a user (needs that user's password)
  rmpath      remove protected folders or files from a user (needs that user's password)
  updatepath  update/replace protected folders or files for a user (needs that user's password)
  addfile     add protected file(s) to a user (needs that user's password)
  users       list users and their protected folders and files
  run         load the kernel guard and serve logins (root)
  login       authenticate and get a shell (or command) unlocked; alias: -login
  logout      lock paths unlocked with 'login -all-apps' for your Linux UID; alias: -logout
  reload      rescan protected folders and files (root)
  service     install, uninstall, or check the systemd auto-start service
  stop        remove all protection and stop the daemon (root + every user's password)
  check       check that this kernel can run fsprotect (no root needed)

Examples:
  sudo fsprotect useradd -path /home/alice/vault -file /etc/mysecret.txt
  sudo fsprotect useradd -user alice -path /home/alice/vault
  sudo fsprotect userdel -user alice
  fsprotect passwd
  fsprotect recover
  sudo fsprotect addpath -path /etc/secret
  sudo fsprotect rmpath -path /etc/secret
  sudo fsprotect updatepath -old /etc/secret -new /etc/secret2
  sudo fsprotect addpath -path /srv/reports -allow read
  sudo fsprotect service install
  fsprotect login
  fsprotect -login
  fsprotect -login -all-apps -for 1h
  fsprotect logout
  sudo fsprotect stop
  fsprotect check

Run "fsprotect <command> -h" for each command's flags.
`)
}

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]

	var err error
	switch cmd {
	case "useradd":
		err = cmdUseradd(args)
	case "userdel":
		err = cmdUserdel(args)
	case "passwd":
		err = cmdPasswd(args)
	case "recover":
		err = cmdRecover(args)
	case "addpath":
		err = cmdAddpath(args)
	case "rmpath":
		err = cmdRmpath(args)
	case "updatepath":
		err = cmdUpdatepath(args)
	case "addfile":
		err = cmdAddfile(args)
	case "users":
		err = cmdUsers(args)
	case "run":
		err = cmdRun(args)
	case "login", "-login", "--login":
		err = cmdLogin(args)
	case "logout", "-logout", "--logout":
		err = cmdLogout(args)
	case "reload":
		err = cmdReload(args)
	case "service":
		err = cmdService(args)
	case "check":
		err = cmdCheck(args)
	case "stop":
		err = cmdStop(args)
	case "help", "-h", "-help", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			err = fmt.Errorf("%w (try with sudo; while the daemon runs, the user db can only be changed through it)", err)
		}
		log.Fatal(err)
	}
}

// pathList is a flag that can be repeated and/or comma-separated.
type pathList []string

func (p *pathList) String() string { return strings.Join(*p, ",") }

func (p *pathList) Set(v string) error {
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			*p = append(*p, s)
		}
	}
	return nil
}

// daemonUp reports whether a daemon answers on sock. While one does, the
// user db is locked and every change goes through it.
func daemonUp(sock string) bool {
	c, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// dbFolder is the folder holding the user db, as the daemon will lock it.
func dbFolder(dbPath string) string {
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		return filepath.Dir(dbPath)
	}
	return filepath.Dir(abs)
}

// ask sends req to the daemon and turns a refusal into an error.
func ask(sock string, req request) (*response, error) {
	resp, err := sendRequest(sock, req)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("%s: %s", req.Op, resp.Error)
	}
	return resp, nil
}

func printUsers(users []userInfo) {
	if len(users) == 0 {
		fmt.Println("No users.")
	}
	for _, u := range users {
		if u.UID != nil {
			fmt.Printf("%-3d %s (uid %d)\n", u.ID, u.Name, *u.UID)
		} else {
			fmt.Printf("%-3d %s\n", u.ID, u.Name)
		}
		for _, p := range u.Paths {
			var notes []string
			if a, ok := u.Access[p]; ok {
				notes = append(notes, "others may "+a)
			}
			if apps := u.Apps[p]; len(apps) > 0 {
				notes = append(notes, "apps: "+strings.Join(apps, ", "))
			}
			if uids := u.AllowUsers[p]; len(uids) > 0 {
				notes = append(notes, "users: "+strings.Join(formatUIDStrings(uids), ", "))
			}
			if len(notes) > 0 {
				fmt.Printf("      %s   (%s)\n", p, strings.Join(notes, "; "))
			} else {
				fmt.Printf("      %s\n", p)
			}
		}
	}
}

const allowHelp = "what everyone outside the user's session may do with these paths: none (default), read, write, create, delete, or all (comma-separated). " +
	"Rename requires both create and delete; chmod/chown stay blocked; the usual Linux permissions decide who gets the access"

const appsHelp = "restrict -allow access to specific executable names or paths (comma-separated, e.g. nginx,nano); use 'none' to clear and allow all processes (no time limit)"

func addAppsFlag(fs *flag.FlagSet) *pathList {
	var apps pathList
	fs.Var(&apps, "allow-apps", appsHelp)
	return &apps
}

const allowUsersHelp = "restrict -allow access to specific Linux usernames or UIDs (comma-separated, e.g. nginx,www-data); use 'none' to clear and allow all users (no time limit)"

func addAllowUsersFlag(fs *flag.FlagSet) *pathList {
	var users pathList
	fs.Var(&users, "allow-users", allowUsersHelp)
	return &users
}

func formatUIDStrings(uids []uint32) []string {
	if len(uids) == 0 {
		return nil
	}
	out := make([]string, len(uids))
	for i, uid := range uids {
		out[i] = fmt.Sprintf("%d", uid)
	}
	return out
}

// addAllowFlag adds -allow and returns a function that checks its value.
func addAllowFlag(fs *flag.FlagSet) (*string, func() error) {
	allow := fs.String("allow", "", allowHelp)
	return allow, func() error {
		_, _, err := parseAccess(*allow)
		return err
	}
}

func printRecoveryKey(key string) {
	if key == "" {
		return
	}
	fmt.Println("Recovery key (save this somewhere safe; it will not be shown again):")
	fmt.Printf("  %s\n", key)
}

// clientFlags are the flags the user-management commands share.
type clientFlags struct {
	db, sock, user *string
	pwStdin        *bool
}

func addClientFlags(fs *flag.FlagSet, userHelp, stdinHelp string) clientFlags {
	return clientFlags{
		db:      fs.String("db", defaultDB, "user database file (used directly only while the daemon is not running)"),
		sock:    fs.String("socket", defaultSocket, "daemon socket"),
		user:    fs.String("user", "", userHelp),
		pwStdin: fs.Bool("password-stdin", false, stdinHelp),
	}
}

const userDefaultHelp = "vault user name (defaults to $FSPROTECT_USER or current Linux login user)"

// userName is -user, $FSPROTECT_USER (set inside a login shell), or the
// invoking Linux login user.
func (c clientFlags) userName() string {
	return resolveUser(*c.user)
}

const pwStdinHelp = "read the user's password from the first line of stdin instead of prompting"

func collectAndNormalizePaths(paths, files []string) ([]string, error) {
	if len(paths) == 0 && len(files) == 0 {
		return nil, errors.New("at least one -path or -file is required")
	}
	var out []string
	if len(paths) > 0 {
		clean, err := normalizePaths(paths)
		if err != nil {
			return nil, err
		}
		out = append(out, clean...)
	}
	if len(files) > 0 {
		cleanFiles, err := normalizeFiles(files)
		if err != nil {
			return nil, err
		}
		for _, f := range cleanFiles {
			if !slices.Contains(out, f) {
				out = append(out, f)
			}
		}
	}
	return out, nil
}

func collectAllowMissingPaths(paths, files []string) ([]string, error) {
	var out []string
	for _, raw := range append(slices.Clone(paths), files...) {
		norm, err := normalizePathAllowMissing(raw)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	return out, nil
}

func cmdUseradd(args []string) error {
	fs := flag.NewFlagSet("useradd", flag.ExitOnError)
	cf := addClientFlags(fs, "vault user name (defaults to current Linux login user and binds its UID)", "read the password from the first line of stdin instead of prompting")
	allow, checkAllow := addAllowFlag(fs)
	appsFlag := addAppsFlag(fs)
	allowUsersFlag := addAllowUsersFlag(fs)
	var paths, files pathList
	fs.Var(&paths, "path", "folder or file to protect; repeat the flag or comma-separate for several")
	fs.Var(&files, "file", "regular file to protect; repeat the flag or comma-separate for several")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: sudo fsprotect useradd [-user NAME] (-path PATH | -file FILE)... [-allow ACCESS] [-allow-apps APP[,APP...]] [-allow-users USER[,USER...]] [-password-stdin]")
		fmt.Fprintln(fs.Output(), "When -user is omitted, captures the current Linux login user and binds its UID.")
		fmt.Fprintln(fs.Output(), "If the user already exists, prompts for their password and adds/updates paths instead of creating a duplicate.")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	sysName, sysUID, hasSys := detectSystemUser()
	name := *cf.user // never $FSPROTECT_USER: defaults to the Linux login user
	var capturedUID *uint32
	if name == "" {
		if !hasSys {
			fs.Usage()
			return errors.New("useradd: could not detect system user; pass -user NAME")
		}
		name = sysName
		capturedUID = &sysUID
	} else if hasSys && name == sysName {
		capturedUID = &sysUID
	}
	if len(paths) == 0 && len(files) == 0 {
		fs.Usage()
		return errors.New("useradd: at least one -path or -file is required")
	}
	if !validName.MatchString(name) {
		return fmt.Errorf("invalid user name %q: use 1-32 letters, digits, '.', '_' or '-'", name)
	}
	if err := checkAllow(); err != nil {
		return err
	}
	apps, clearApps, err := normalizeApps(*appsFlag)
	if err != nil {
		return err
	}
	allowUsers, clearUsers, err := normalizeAllowUsers(*allowUsersFlag)
	if err != nil {
		return err
	}
	allowUserStrs := formatUIDStrings(allowUsers)
	clean, err := collectAndNormalizePaths(paths, files)
	if err != nil {
		return err
	}

	if daemonUp(*cf.sock) {
		usersResp, err := ask(*cf.sock, request{Op: "users"})
		if err != nil {
			return err
		}
		if capturedUID != nil {
			for _, u := range usersResp.Users {
				if u.UID != nil && *u.UID == *capturedUID && u.Name != name {
					return fmt.Errorf("linux uid %d is already registered under user %q (pass -user %s)", *capturedUID, u.Name, u.Name)
				}
			}
		}
		exists := slices.ContainsFunc(usersResp.Users, func(u userInfo) bool { return u.Name == name })
		if exists {
			fmt.Fprintf(os.Stderr, "User %q already exists; verifying password to add/update protected paths.\n", name)
			pw, err := readPassword(fmt.Sprintf("Password for %s: ", name), *cf.pwStdin)
			if err != nil {
				return err
			}
			defer pw.wipe()
			resp, err := ask(*cf.sock, request{Op: "addpath", User: name, UID: capturedUID, Password: pw, Paths: clean, Access: *allow, Apps: apps, ClearApps: clearApps, AllowUsers: allowUserStrs, ClearUsers: clearUsers})
			if err != nil {
				return err
			}
			fmt.Println("Protected now:")
			printUsers(resp.Users)
			return nil
		}
		pw, err := readNewPassword(*cf.pwStdin)
		if err != nil {
			return err
		}
		defer pw.wipe()
		resp, err := ask(*cf.sock, request{Op: "useradd", User: name, UID: capturedUID, Password: pw, Paths: clean, Access: *allow, Apps: apps, ClearApps: clearApps, AllowUsers: allowUserStrs, ClearUsers: clearUsers})
		if err != nil {
			return err
		}
		fmt.Println("Added and protected now:")
		printUsers(resp.Users)
		printRecoveryKey(resp.RecoveryKey)
		return nil
	}

	if err := refuseOwnFolders(clean, dbFolder(*cf.db), *cf.sock); err != nil {
		return err
	}
	db, err := loadDB(*cf.db, true)
	if err != nil {
		return err
	}
	if err := db.checkUIDFree(name, capturedUID); err != nil {
		return err
	}
	if err := db.checkOwnership(name, clean); err != nil {
		return err
	}
	if existing := db.find(name); existing != nil {
		fmt.Fprintf(os.Stderr, "User %q already exists in %s; verifying password to add/update protected paths.\n", name, *cf.db)
		pw, err := readPassword(fmt.Sprintf("Password for %s: ", name), *cf.pwStdin)
		if err != nil {
			return err
		}
		defer pw.wipe()
		if !checkPassword(existing, pw) {
			return errors.New("useradd: authentication failed")
		}
		changed, err := db.applyAddPaths(existing, capturedUID, clean, *allow, apps, clearApps, allowUsers, clearUsers)
		if err != nil {
			return err
		}
		if !changed {
			fmt.Printf("User %q already protects all of those paths, with that access.\n", existing.Name)
			return nil
		}
		if err := db.save(*cf.db); err != nil {
			return err
		}
		fmt.Printf("Updated %s (the daemon is not running; protection starts with: sudo fsprotect run):\n", *cf.db)
		printUsers([]userInfo{existing.info()})
		return nil
	}

	pw, err := readNewPassword(*cf.pwStdin)
	if err != nil {
		return err
	}
	defer pw.wipe()
	u, recKey, err := db.addUser(name, pw, clean)
	if err != nil {
		return err
	}
	if _, err := db.bindUID(u, capturedUID); err != nil {
		return err
	}
	if _, err := u.setAccess(clean, *allow); err != nil {
		return err
	}
	if _, err := u.setApps(clean, apps, clearApps); err != nil {
		return err
	}
	if _, err := u.setAllowUsers(clean, allowUsers, clearUsers); err != nil {
		return err
	}
	if err := db.save(*cf.db); err != nil {
		return err
	}
	fmt.Printf("Added to %s (the daemon is not running; protection starts with: sudo fsprotect run):\n", *cf.db)
	printUsers([]userInfo{u.info()})
	printRecoveryKey(recKey)
	return nil
}

func cmdUserdel(args []string) error {
	fs := flag.NewFlagSet("userdel", flag.ExitOnError)
	cf := addClientFlags(fs, "vault user to delete (required)", pwStdinHelp)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: sudo fsprotect userdel -user NAME [-password-stdin]")
		fmt.Fprintln(fs.Output(), "Deletes the user with its paths, access settings, password and recovery key. Needs that user's password.")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	name := *cf.user // never $FSPROTECT_USER: deleting must be explicit
	if name == "" {
		fs.Usage()
		return errors.New("userdel: -user is required")
	}

	if daemonUp(*cf.sock) {
		pw, err := readPassword(fmt.Sprintf("Password for %s: ", name), *cf.pwStdin)
		if err != nil {
			return err
		}
		defer pw.wipe()
		resp, err := ask(*cf.sock, request{Op: "userdel", User: name, Password: pw})
		if err != nil {
			return err
		}
		fmt.Printf("Deleted user %s. These are no longer protected:\n", name)
		printUsers(resp.Users)
		return nil
	}

	db, err := loadDB(*cf.db, false)
	if err != nil {
		return err
	}
	u := db.find(name)
	if u == nil {
		return fmt.Errorf("no user %q in %s", name, *cf.db)
	}
	// Deleting can't be undone (the hashes go), so ask here too.
	pw, err := readPassword(fmt.Sprintf("Password for %s: ", name), *cf.pwStdin)
	if err != nil {
		return err
	}
	defer pw.wipe()
	if !checkPassword(u, pw) {
		return errors.New("userdel: authentication failed")
	}
	if _, err := db.removeUser(name); err != nil {
		return err
	}
	if err := db.save(*cf.db); err != nil {
		return err
	}
	fmt.Printf("Deleted user %s from %s. Its paths were:\n", name, *cf.db)
	printUsers([]userInfo{u.info()})
	return nil
}

// secretChange is what passwd and recover share: one secret proves who you
// are (the current password, or the recovery key), then a new password.
type secretChange struct {
	op, prompt, done string
	rotateKey        bool
	check            func(*User, secret) bool
}

func cmdPasswd(args []string) error {
	fs := flag.NewFlagSet("passwd", flag.ExitOnError)
	cf := addClientFlags(fs, userDefaultHelp, "read current password (line 1) and new password (line 2) from stdin")
	rotateKey := fs.Bool("rotate-key", false, "also generate a new recovery key and display it")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: fsprotect passwd [-user NAME] [-rotate-key] [-password-stdin]")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	return changeSecret(fs, cf, secretChange{
		op: "passwd", prompt: "Current password for %s: ", done: "Password updated for %s",
		rotateKey: *rotateKey, check: checkPassword,
	})
}

func cmdRecover(args []string) error {
	fs := flag.NewFlagSet("recover", flag.ExitOnError)
	cf := addClientFlags(fs, userDefaultHelp, "read recovery key (line 1) and new password (line 2) from stdin")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: fsprotect recover [-user NAME] [-password-stdin]")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	return changeSecret(fs, cf, secretChange{
		op: "recover", prompt: "Recovery key for %s: ", done: "Password reset via recovery key for %s (the old key no longer works)",
		rotateKey: true, check: checkRecoveryKey,
	})
}

func changeSecret(fs *flag.FlagSet, cf clientFlags, c secretChange) error {
	user := cf.userName()
	if user == "" {
		fs.Usage()
		return fmt.Errorf("%s: -user is required", c.op)
	}
	sec, err := readPassword(fmt.Sprintf(c.prompt, user), *cf.pwStdin)
	if err != nil {
		return err
	}
	defer sec.wipe()
	newPw, err := readNewPassword(*cf.pwStdin)
	if err != nil {
		return err
	}
	defer newPw.wipe()

	if daemonUp(*cf.sock) {
		req := request{Op: c.op, User: user, NewPassword: newPw, RotateKey: c.rotateKey}
		if c.op == "recover" {
			req.RecoveryKey = sec
		} else {
			req.Password = sec
		}
		resp, err := ask(*cf.sock, req)
		if err != nil {
			return err
		}
		fmt.Printf(c.done+".\n", user)
		printRecoveryKey(resp.RecoveryKey)
		return nil
	}

	db, err := loadDB(*cf.db, false)
	if err != nil {
		return err
	}
	u := db.find(user)
	if !c.check(u, sec) {
		return fmt.Errorf("%s: authentication failed", c.op)
	}
	if err := u.setPassword(newPw); err != nil {
		return err
	}
	var recKey string
	if c.rotateKey {
		if recKey, err = u.generateRecoveryKey(); err != nil {
			return err
		}
	}
	if err := db.save(*cf.db); err != nil {
		return err
	}
	fmt.Printf(c.done+" in %s.\n", user, *cf.db)
	printRecoveryKey(recKey)
	return nil
}

// runPathEdit changes a user's paths: through the daemon (which needs the
// user's password) while it runs, or directly in the db file otherwise.
// offlinePaths are new paths to keep off fsprotect's own folders.
func runPathEdit(cf clientFlags, user string, req request, offlinePaths []string,
	offlineFn func(db *DB, u *User) (changed bool, note string, err error), onlineMsg string) error {
	if daemonUp(*cf.sock) {
		pw, err := readPassword(fmt.Sprintf("Password for %s: ", user), *cf.pwStdin)
		if err != nil {
			return err
		}
		defer pw.wipe()
		req.User = user
		req.Password = pw
		resp, err := ask(*cf.sock, req)
		if err != nil {
			return err
		}
		fmt.Println(onlineMsg)
		printUsers(resp.Users)
		return nil
	}

	if err := refuseOwnFolders(offlinePaths, dbFolder(*cf.db), *cf.sock); err != nil {
		return err
	}
	db, err := loadDB(*cf.db, false)
	if err != nil {
		return err
	}
	u := db.find(user)
	if u == nil {
		return fmt.Errorf("no user %q in %s (create it with useradd)", user, *cf.db)
	}
	changed, note, err := offlineFn(db, u)
	if err != nil {
		return err
	}
	if !changed {
		if note != "" {
			fmt.Println(note)
		}
		return nil
	}
	if err := db.save(*cf.db); err != nil {
		return err
	}
	fmt.Printf("Saved to %s (the daemon is not running; protection starts with: sudo fsprotect run):\n", *cf.db)
	printUsers([]userInfo{u.info()})
	return nil
}

func cmdAddpath(args []string) error {
	return cmdAddPathOrFile("addpath", false, args)
}

func cmdAddfile(args []string) error {
	return cmdAddPathOrFile("addfile", true, args)
}

func cmdAddPathOrFile(cmdName string, filesOnly bool, args []string) error {
	fs := flag.NewFlagSet(cmdName, flag.ExitOnError)
	cf := addClientFlags(fs, userDefaultHelp, pwStdinHelp)
	allow, checkAllow := addAllowFlag(fs)
	appsFlag := addAppsFlag(fs)
	allowUsersFlag := addAllowUsersFlag(fs)
	var paths, files pathList
	if filesOnly {
		fs.Var(&files, "file", "regular file to protect; repeat the flag or comma-separate for several")
		fs.Var(&files, "path", "alias for -file")
		fs.Usage = func() {
			fmt.Fprintln(fs.Output(), "Usage: sudo fsprotect addfile [-user NAME] -file FILE [-file FILE...] [-allow ACCESS] [-allow-apps APP[,APP...]] [-allow-users USER[,USER...]] [-password-stdin]")
			fmt.Fprintln(fs.Output(), "With -allow/-allow-apps/-allow-users, files the user already protects get those settings.")
			fs.PrintDefaults()
		}
	} else {
		fs.Var(&paths, "path", "folder or file to protect; repeat the flag or comma-separate for several")
		fs.Var(&files, "file", "regular file to protect; repeat the flag or comma-separate for several")
		fs.Usage = func() {
			fmt.Fprintln(fs.Output(), "Usage: sudo fsprotect addpath [-user NAME] (-path PATH | -file FILE)... [-allow ACCESS] [-allow-apps APP[,APP...]] [-allow-users USER[,USER...]] [-password-stdin]")
			fmt.Fprintln(fs.Output(), "With -allow/-allow-apps/-allow-users, paths the user already protects get those settings.")
			fs.PrintDefaults()
		}
	}
	fs.Parse(args)
	user := cf.userName()
	if user == "" || (len(paths) == 0 && len(files) == 0) {
		fs.Usage()
		return fmt.Errorf("%s: -user and at least one path are required", cmdName)
	}
	if err := checkAllow(); err != nil {
		return err
	}
	apps, clearApps, err := normalizeApps(*appsFlag)
	if err != nil {
		return err
	}
	allowUsers, clearUsers, err := normalizeAllowUsers(*allowUsersFlag)
	if err != nil {
		return err
	}
	allowUserStrs := formatUIDStrings(allowUsers)
	clean, err := collectAndNormalizePaths(paths, files)
	if err != nil {
		return err
	}
	return runPathEdit(cf, user, request{Op: "addpath", Paths: clean, Access: *allow, Apps: apps, ClearApps: clearApps, AllowUsers: allowUserStrs, ClearUsers: clearUsers}, clean,
		func(db *DB, u *User) (bool, string, error) {
			changed, err := db.applyAddPaths(u, nil, clean, *allow, apps, clearApps, allowUsers, clearUsers)
			if err != nil {
				return false, "", err
			}
			if !changed {
				return false, fmt.Sprintf("User %q already protects all of those paths, with that access.", u.Name), nil
			}
			return true, "", nil
		},
		"Protected now:",
	)
}

func cmdRmpath(args []string) error {
	fs := flag.NewFlagSet("rmpath", flag.ExitOnError)
	cf := addClientFlags(fs, userDefaultHelp, pwStdinHelp)
	var paths, files pathList
	fs.Var(&paths, "path", "protected folder or file to remove; repeat or comma-separate for several")
	fs.Var(&files, "file", "protected file to remove; repeat or comma-separate for several")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: sudo fsprotect rmpath [-user NAME] (-path PATH | -file FILE)... [-password-stdin]")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	user := cf.userName()
	if user == "" || (len(paths) == 0 && len(files) == 0) {
		fs.Usage()
		return errors.New("rmpath: -user and at least one -path or -file are required")
	}
	clean, err := collectAllowMissingPaths(paths, files)
	if err != nil {
		return err
	}
	return runPathEdit(cf, user, request{Op: "rmpath", Paths: clean}, nil,
		func(db *DB, u *User) (bool, string, error) {
			n, err := db.removePaths(u, clean)
			return n > 0, "", err
		},
		"Updated protected paths:",
	)
}

func cmdUpdatepath(args []string) error {
	fs := flag.NewFlagSet("updatepath", flag.ExitOnError)
	cf := addClientFlags(fs, userDefaultHelp, pwStdinHelp)
	oldPath := fs.String("old", "", "existing protected path to replace (use with -new)")
	newPath := fs.String("new", "", "new folder or file path (use with -old)")
	allow, checkAllow := addAllowFlag(fs)
	appsFlag := addAppsFlag(fs)
	allowUsersFlag := addAllowUsersFlag(fs)
	var paths, files pathList
	fs.Var(&paths, "path", "replacement folder or file path (replaces entire protected list)")
	fs.Var(&files, "file", "replacement regular file path (replaces entire protected list)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: sudo fsprotect updatepath [-user NAME] (-old OLD -new NEW | (-path PATH | -file FILE)...) [-allow ACCESS] [-allow-apps APP[,APP...]] [-allow-users USER[,USER...]] [-password-stdin]")
		fmt.Fprintln(fs.Output(), "Without -allow/-allow-apps/-allow-users, a replaced path keeps its settings and new ones allow nothing.")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	user := cf.userName()
	single := *oldPath != "" || *newPath != ""
	hasList := len(paths) > 0 || len(files) > 0
	if user == "" || single == hasList || (single && (*oldPath == "" || *newPath == "")) {
		fs.Usage()
		return errors.New("updatepath: -user and either (-old and -new) or (-path/-file) are required")
	}
	if err := checkAllow(); err != nil {
		return err
	}
	apps, clearApps, err := normalizeApps(*appsFlag)
	if err != nil {
		return err
	}
	allowUsers, clearUsers, err := normalizeAllowUsers(*allowUsersFlag)
	if err != nil {
		return err
	}
	allowUserStrs := formatUIDStrings(allowUsers)

	if single {
		oldNorm, err := normalizePathAllowMissing(*oldPath)
		if err != nil {
			return err
		}
		cleanNew, err := normalizePaths([]string{*newPath})
		if err != nil {
			return err
		}
		return runPathEdit(cf, user, request{Op: "updatepath", OldPath: oldNorm, NewPath: cleanNew[0], Access: *allow, Apps: apps, ClearApps: clearApps, AllowUsers: allowUserStrs, ClearUsers: clearUsers}, cleanNew,
			func(db *DB, u *User) (bool, string, error) {
				if err := db.replacePath(u, oldNorm, cleanNew[0]); err != nil {
					return false, "", err
				}
				if err := setAccessIfGiven(u, cleanNew, *allow); err != nil {
					return false, "", err
				}
				if _, err := u.setApps(cleanNew, apps, clearApps); err != nil {
					return false, "", err
				}
				_, err := u.setAllowUsers(cleanNew, allowUsers, clearUsers)
				return true, "", err
			},
			"Updated protected paths:",
		)
	}

	clean, err := collectAndNormalizePaths(paths, files)
	if err != nil {
		return err
	}
	return runPathEdit(cf, user, request{Op: "updatepath", Paths: clean, Access: *allow, Apps: apps, ClearApps: clearApps, AllowUsers: allowUserStrs, ClearUsers: clearUsers}, clean,
		func(db *DB, u *User) (bool, string, error) {
			if err := db.setPaths(u, clean); err != nil {
				return false, "", err
			}
			if err := setAccessIfGiven(u, clean, *allow); err != nil {
				return false, "", err
			}
			if _, err := u.setApps(clean, apps, clearApps); err != nil {
				return false, "", err
			}
			_, err := u.setAllowUsers(clean, allowUsers, clearUsers)
			return true, "", err
		},
		"Updated protected paths:",
	)
}

func cmdUsers(args []string) error {
	fs := flag.NewFlagSet("users", flag.ExitOnError)
	dbPath := fs.String("db", defaultDB, "user database file (used directly only while the daemon is not running)")
	sock := fs.String("socket", defaultSocket, "daemon socket")
	fs.Parse(args)

	if daemonUp(*sock) {
		resp, err := ask(*sock, request{Op: "users"})
		if err != nil {
			return err
		}
		printUsers(resp.Users)
		return nil
	}
	db, err := loadDB(*dbPath, false)
	if err != nil {
		return err
	}
	printUsers(db.list())
	return nil
}

func cmdReload(args []string) error {
	fs := flag.NewFlagSet("reload", flag.ExitOnError)
	sock := fs.String("socket", defaultSocket, "daemon socket")
	fs.Parse(args)
	if _, err := ask(*sock, request{Op: "reload"}); err != nil {
		return err
	}
	fmt.Println("Reloaded: protected folders and files rescanned.")
	return nil
}

func cmdService(args []string) error {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: sudo fsprotect service <install|uninstall|status> [flags]")
		return errors.New("service: subcommand required (install, uninstall, or status)")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "install":
		return cmdServiceInstall(rest)
	case "uninstall":
		return cmdServiceUninstall(rest)
	case "status":
		return cmdServiceStatus(rest)
	default:
		fmt.Fprintln(os.Stderr, "Usage: sudo fsprotect service <install|uninstall|status> [flags]")
		return fmt.Errorf("service: unknown subcommand %q", sub)
	}
}

func systemdActive() bool {
	_, err := os.Stat("/run/systemd/system")
	return err == nil
}

func cmdServiceInstall(args []string) error {
	fs := flag.NewFlagSet("service install", flag.ExitOnError)
	binPath := fs.String("bin", defaultServiceBin, "target binary path")
	unitPath := fs.String("unit", defaultServiceUnit, "systemd unit destination")
	sock := fs.String("socket", defaultSocket, "daemon socket")
	noStart := fs.Bool("no-start", false, "enable the service for boot without starting it immediately")
	fs.Parse(args)

	if os.Geteuid() != 0 {
		return errors.New("service install needs root: sudo fsprotect service install")
	}
	// A unit in /etc would override the package's, and the package manager
	// would no longer be the one updating it.
	if _, err := os.Stat(packagedServiceUnit); err == nil && *unitPath == defaultServiceUnit {
		return fmt.Errorf("fsprotect is installed from a package (%s); update it with the package manager instead", packagedServiceUnit)
	}
	// A service that can't start on this kernel would fail at every boot.
	_, kr, _, err := selectKernelSpec()
	if err != nil {
		return err
	}
	if kr.err() != nil {
		printKernelReport(kr, false)
		return errors.New("service not installed")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	if err := installBinary(exe, *binPath); err != nil {
		return fmt.Errorf("installing binary to %s: %w", *binPath, err)
	}

	unit := strings.ReplaceAll(embeddedServiceUnit, defaultServiceBin, *binPath)
	_, unitExistedErr := os.Stat(*unitPath)
	unitExisted := unitExistedErr == nil
	if err := writeFileAtomic(*unitPath, []byte(unit), 0o644, 0o755); err != nil {
		return fmt.Errorf("writing unit %s: %w", *unitPath, err)
	}
	fmt.Printf("Installed %s and %s.\n", *binPath, *unitPath)

	if !systemdActive() {
		if _, err := exec.LookPath("systemctl"); err == nil {
			_ = runCmdOutput("systemctl", "enable", filepath.Base(*unitPath))
		}
		fmt.Println("systemd is not PID 1 in this session; service will auto-start on systemd boot.")
		return nil
	}

	cleanupUnit := func() {
		if !unitExisted {
			_ = os.Remove(*unitPath)
		}
	}
	if err := runCmdOutput("systemctl", "daemon-reload"); err != nil {
		cleanupUnit()
		return err
	}
	if err := runCmdOutput("systemctl", "enable", filepath.Base(*unitPath)); err != nil {
		cleanupUnit()
		return err
	}
	if *noStart {
		fmt.Println("Service enabled for boot (-no-start set).")
		return nil
	}
	if daemonUp(*sock) {
		// The daemon guards the service only once it is enabled: have it look.
		if _, err := ask(*sock, request{Op: "reload"}); err != nil {
			return err
		}
		fmt.Printf("Service enabled for boot (a fsprotect daemon is already active on %s).\n", *sock)
		return nil
	}
	if err := runCmdOutput("systemctl", "start", filepath.Base(*unitPath)); err != nil {
		return err
	}
	fmt.Println("fsprotect service enabled and started.")
	return nil
}

func cmdServiceUninstall(args []string) error {
	fs := flag.NewFlagSet("service uninstall", flag.ExitOnError)
	unitPath := fs.String("unit", defaultServiceUnit, "systemd unit path")
	sock := fs.String("socket", defaultSocket, "daemon socket")
	fs.Parse(args)

	if os.Geteuid() != 0 {
		return errors.New("service uninstall needs root: sudo fsprotect service uninstall")
	}
	if daemonUp(*sock) {
		return errors.New("fsprotect daemon is running; stop it first with 'sudo fsprotect stop'")
	}
	if systemdActive() {
		_ = runCmdOutput("systemctl", "disable", filepath.Base(*unitPath))
	}
	if err := os.Remove(*unitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if systemdActive() {
		_ = runCmdOutput("systemctl", "daemon-reload")
	}
	fmt.Printf("Removed %s.\n", *unitPath)
	return nil
}

func cmdServiceStatus(args []string) error {
	fs := flag.NewFlagSet("service status", flag.ExitOnError)
	unitPath := fs.String("unit", defaultServiceUnit, "systemd unit path")
	sock := fs.String("socket", defaultSocket, "daemon socket")
	fs.Parse(args)

	if _, err := os.Stat(*unitPath); err == nil {
		fmt.Printf("Unit file: %s (installed)\n", *unitPath)
	} else if _, err := os.Stat(packagedServiceUnit); err == nil && *unitPath == defaultServiceUnit {
		fmt.Printf("Unit file: %s (installed by the package)\n", packagedServiceUnit)
	} else {
		fmt.Printf("Unit file: %s (not installed)\n", *unitPath)
	}
	if daemonUp(*sock) {
		fmt.Printf("Daemon socket: %s (active)\n", *sock)
	} else {
		fmt.Printf("Daemon socket: %s (not active)\n", *sock)
	}
	if systemdActive() {
		cmd := exec.Command("systemctl", "status", filepath.Base(*unitPath), "--no-pager")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		_ = cmd.Run()
	}
	return nil
}

func installBinary(src, dst string) error {
	srcInfo, err := os.Stat(src)
	if err != nil {
		return err
	}
	if dstInfo, err := os.Stat(dst); err == nil && os.SameFile(srcInfo, dstInfo) {
		return nil
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if existing, err := os.ReadFile(dst); err == nil && bytes.Equal(existing, data) {
		return os.Chmod(dst, 0o755)
	}
	return writeFileAtomic(dst, data, 0o755, 0o755)
}

func runCmdOutput(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if len(out) > 0 {
		io.Copy(os.Stdout, bytes.NewReader(out))
	}
	if err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func cmdStop(args []string) error {
	fs := flag.NewFlagSet("stop", flag.ExitOnError)
	sock := fs.String("socket", defaultSocket, "daemon socket")
	pwStdin := fs.Bool("password-stdin", false, "read one password per line from stdin, in the order 'fsprotect users' lists the users")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: sudo fsprotect stop [-password-stdin]")
		fmt.Fprintln(fs.Output(), "Removes all protection. Needs the password of every vault user.")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	resp, err := ask(*sock, request{Op: "users"})
	if err != nil {
		return err
	}
	var creds []credential
	defer func() {
		for _, c := range creds {
			c.Password.wipe()
		}
	}()
	for _, u := range resp.Users {
		pw, err := readPassword(fmt.Sprintf("Password for %s: ", u.Name), *pwStdin)
		if err != nil {
			return err
		}
		creds = append(creds, credential{User: u.Name, Password: pw})
	}
	if _, err := ask(*sock, request{Op: "stop", Creds: creds}); err != nil {
		return err
	}
	// The daemon answers first and detaches its hooks after; it removes the
	// socket last. Until then disabling or updating the service still fails.
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if _, err := os.Lstat(*sock); errors.Is(err, os.ErrNotExist) {
			fmt.Println("Protection removed; the daemon has stopped.")
			return nil
		}
	}
	return errors.New("the daemon accepted the stop but hasn't finished yet; see its log")
}
