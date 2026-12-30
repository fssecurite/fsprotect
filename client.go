package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// detectSystemUser returns the invoking Linux login username and UID.
// Under sudo/doas/pkexec it resolves the original login user rather than root.
func detectSystemUser() (string, uint32, bool) {
	if os.Geteuid() == 0 {
		for _, env := range []string{"SUDO_USER", "DOAS_USER"} {
			if name := strings.TrimSpace(os.Getenv(env)); name != "" {
				if u, err := user.Lookup(name); err == nil {
					if uid, ok := parseUID(u.Uid); ok {
						return u.Username, uid, true
					}
				}
				if uid, ok := parseUID(strings.TrimSpace(os.Getenv("SUDO_UID"))); ok && env == "SUDO_USER" {
					return name, uid, true
				}
			}
		}
		for _, env := range []string{"PKEXEC_UID", "SUDO_UID"} {
			if rawUID := strings.TrimSpace(os.Getenv(env)); rawUID != "" {
				if u, err := user.LookupId(rawUID); err == nil {
					if uid, ok := parseUID(u.Uid); ok {
						return u.Username, uid, true
					}
				}
			}
		}
	}
	if u, err := user.Current(); err == nil {
		if uid, ok := parseUID(u.Uid); ok {
			return u.Username, uid, true
		}
	}
	if os.Geteuid() != 0 {
		if name := strings.TrimSpace(os.Getenv("USER")); name != "" {
			if uid := uint32(os.Getuid()); uid != invalidUID {
				return name, uid, true
			}
		}
	}
	return "", 0, false
}

func parseUID(s string) (uint32, bool) {
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || uint32(v) == invalidUID {
		return 0, false
	}
	return uint32(v), true
}

// resolveUser returns explicit, else $FSPROTECT_USER, else the current Linux login user.
func resolveUser(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if u := os.Getenv("FSPROTECT_USER"); u != "" {
		return u
	}
	if sysName, _, ok := detectSystemUser(); ok {
		return sysName
	}
	return ""
}

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	name := fs.String("user", "", "vault user name (defaults to $FSPROTECT_USER or current Linux user)")
	sock := fs.String("socket", defaultSocket, "daemon's login socket")
	pwStdin := fs.Bool("password-stdin", false, "read the password from the first line of stdin instead of prompting")
	allApps := fs.Bool("all-apps", false, "unlock protected paths for all applications running as your Linux UID until 'fsprotect logout'")
	forDur := fs.Duration("for", 0, "with -all-apps: lock again automatically after this long (e.g. 30m, 1h, 8h; max 744h)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: fsprotect login [-user NAME] [-all-apps [-for DURATION]] [-password-stdin] [-- command [args...]]")
		fmt.Fprintln(fs.Output(), "   or: fsprotect -login [-user NAME] [-all-apps [-for DURATION]] [-password-stdin] [-- command [args...]]")
		fmt.Fprintln(fs.Output(), "Without a command, starts your $SHELL with your protected folders and files unlocked.")
		fmt.Fprintln(fs.Output(), "With -all-apps, unlocks for all apps of your Linux UID (Dolphin, Kate, VS Code, etc.) until 'fsprotect logout'.")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if *forDur != 0 && !*allApps {
		return errors.New("login: -for works only with -all-apps (a shell session ends when you exit it)")
	}
	if *forDur < 0 || (*forDur > 0 && *forDur < time.Second) {
		return errors.New("login: -for must be at least 1s")
	}
	loginUser := resolveUser(*name)
	if loginUser == "" {
		fs.Usage()
		return errors.New("login: could not detect user; pass -user NAME")
	}

	pw, err := readPassword(fmt.Sprintf("Password for %s: ", loginUser), *pwStdin)
	if err != nil {
		return err
	}
	defer pw.wipe()
	resp, err := sendRequest(*sock, request{Op: "login", User: loginUser, Password: pw, AllApps: *allApps, ForSeconds: int64(forDur.Round(time.Second) / time.Second)})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("login failed: %s", resp.Error)
	}

	argv := fs.Args()
	if *allApps {
		until := "until you run: fsprotect logout"
		if *forDur > 0 {
			until = fmt.Sprintf("for %s, until %s (or until: fsprotect logout)", forDur.Round(time.Second), time.Now().Add(*forDur).Format("15:04:05 Mon Jan 2"))
		}
		if len(argv) == 0 {
			fmt.Fprintf(os.Stderr, "Authenticated as %s (uid %d) for all applications running as this user, %s\n", loginUser, os.Getuid(), until)
			return nil
		}
		fmt.Fprintf(os.Stderr, "Authenticated as %s (uid %d) for all applications. Paths stay unlocked after %s exits, %s\n", loginUser, os.Getuid(), argv[0], until)
	}

	// This process now holds the session. execve keeps the PID, so the
	// shell or command inherits it, and so does everything started from it.
	if len(argv) == 0 {
		shell := os.Getenv("SHELL")
		if shell == "" {
			shell = "/bin/sh"
		}
		argv = []string{shell}
		fmt.Fprintf(os.Stderr, "Authenticated as %s (uid %d, pid %d). Your protected folders and files are unlocked in this shell; 'exit' locks them again.\n", loginUser, os.Getuid(), os.Getpid())
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	// A core dump would write the session's memory, which may hold protected
	// data, to a file outside the vault. With the hard limit at 0 nothing in
	// the session can raise it again (and outsiders can't change it: the
	// task_setrlimit hook).
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not turn off core dumps: %v\n", err)
	}
	return syscall.Exec(path, argv, sessionEnv(os.Environ(), loginUser))
}

func cmdLogout(args []string) error {
	fs := flag.NewFlagSet("logout", flag.ExitOnError)
	name := fs.String("user", "", "vault user to lock (defaults to locking all -all-apps unlocks for your Linux UID)")
	sock := fs.String("socket", defaultSocket, "daemon's login socket")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: fsprotect logout [-user NAME] [-socket PATH]")
		fmt.Fprintln(fs.Output(), "   or: fsprotect -logout [-user NAME] [-socket PATH]")
		fmt.Fprintln(fs.Output(), "Locks protected paths unlocked with 'fsprotect login -all-apps' for your Linux UID.")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	resp, err := sendRequest(*sock, request{Op: "logout", User: *name})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("logout failed: %s", resp.Error)
	}
	if *name != "" {
		fmt.Printf("Locked: all-apps access disabled for user %s (uid %d).\n", *name, os.Getuid())
	} else {
		fmt.Printf("Locked: all-apps access disabled for uid %d.\n", os.Getuid())
	}
	return nil
}

// sessionEnv is the environment a session starts with: the caller's, minus
// the variables that make every program load extra code (anything that can
// set your environment could otherwise run code inside your session), plus
// FSPROTECT_USER.
func sessionEnv(env []string, user string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "LD_PRELOAD", "LD_AUDIT", "FSPROTECT_USER":
			continue
		}
		out = append(out, kv)
	}
	return append(out, "FSPROTECT_USER="+user)
}

func sendRequest(sock string, req request) (*response, error) {
	conn, err := net.DialTimeout("unix", sock, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the fsprotect daemon at %s (is 'sudo fsprotect run' active?): %w", sock, err)
	}
	defer conn.Close()
	// Generous: the daemon may rescan big folders (addpath) or check every
	// user's password (stop) before it replies, and a reply that comes too
	// late would report a change as failed after it was made.
	conn.SetDeadline(time.Now().Add(5 * time.Minute))
	sendErr := json.NewEncoder(conn).Encode(req)
	// Read the reply even if sending failed: over the connection limit the
	// daemon answers and hangs up without reading, and its answer says why.
	var resp response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		if sendErr != nil {
			return nil, sendErr
		}
		return nil, fmt.Errorf("reading daemon reply: %w", err)
	}
	return &resp, nil
}

// readNewPassword gets a new password, checking length and asking twice when prompting.
func readNewPassword(fromStdin bool) (secret, error) {
	pw, err := readPassword("New password: ", fromStdin)
	if err != nil {
		return nil, err
	}
	if len(pw) < minPasswordLen {
		pw.wipe()
		return nil, fmt.Errorf("password must be at least %d characters", minPasswordLen)
	}
	if fromStdin {
		return pw, nil
	}
	again, err := readPassword("Repeat password: ", false)
	if err != nil {
		return nil, err
	}
	defer again.wipe()
	if !bytes.Equal(pw, again) {
		pw.wipe()
		return nil, errors.New("passwords do not match")
	}
	return pw, nil
}

// readPassword prompts on the terminal with echo off, or reads one line from
// stdin. It never reads past that line, so a command run by login still gets
// the rest of stdin.
func readPassword(prompt string, fromStdin bool) (secret, error) {
	if fromStdin {
		return readLine(os.Stdin)
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("no terminal to prompt on; pass -password-stdin and pipe the password in")
	}
	defer tty.Close()

	fd := int(tty.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, fmt.Errorf("reading terminal settings: %w", err)
	}
	noEcho := *old
	noEcho.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &noEcho); err != nil {
		return nil, fmt.Errorf("turning off echo: %w", err)
	}
	restore := func() { unix.IoctlSetTermios(fd, unix.TCSETS, old) }
	defer restore()

	// Put echo back if the user hits Ctrl-C at the prompt.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer func() { signal.Stop(sigs); close(sigs) }()
	go func() {
		if _, ok := <-sigs; ok {
			restore()
			fmt.Fprintln(tty)
			os.Exit(130)
		}
	}()

	fmt.Fprint(tty, prompt)
	line, err := readLine(tty)
	fmt.Fprintln(tty)
	return line, err
}

func readLine(r io.Reader) (secret, error) {
	// Sized for the longest password up front: growing it would leave
	// copies of the first part behind.
	buf := make(secret, 0, 1025)
	b := make([]byte, 1)
	defer clear(b)
	for {
		n, err := r.Read(b)
		if n == 1 {
			if b[0] == '\n' {
				break
			}
			buf = append(buf, b[0])
			if len(buf) > 1024 {
				buf.wipe()
				return nil, errors.New("password too long")
			}
		}
		if err == io.EOF {
			if len(buf) == 0 {
				return nil, errors.New("no password given")
			}
			break
		}
		if err != nil {
			buf.wipe()
			return nil, err
		}
	}
	if len(buf) > 0 && buf[len(buf)-1] == '\r' {
		buf = buf[:len(buf)-1]
	}
	return buf, nil
}
