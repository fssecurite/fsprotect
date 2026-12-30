package main

// The boot service. Protection lasts across a reboot only if systemd starts
// the daemon again, so while the daemon runs nobody, root included, may
// disable, mask, edit or delete its service. "fsprotect stop", with every
// vault user's password, is the way to do that.
//
// This covers the service's files. It can't stop a root user from booting
// something else (recovery mode, another system, changed kernel options).

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const serviceUnit = "fsprotect.service"

// Flags in the guarded_dirs map; must match DIR_* in protector.bpf.c.
const (
	dirFixed = 1 // may not be renamed or removed
	dirUnits = 2 // no new fsprotect.service (or .d) in it
)

// unitDirs are systemd's unit folders that survive a reboot, first wins.
var unitDirs = []string{
	"/etc/systemd/system.control", "/etc/systemd/system", "/etc/systemd/system.attached",
	"/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
}

// bootService is what an enabled service consists of. Empty if it isn't
// enabled: then it may still be installed, enabled or removed freely.
type bootService struct {
	files  []string // enable links, unit files, drop-in folders, the program
	masked bool     // enabled, but a unit file points to /dev/null
}

func findBootService(root string) bootService {
	var b bootService
	if root == "" {
		return b
	}
	add := func(p string) {
		if !slices.Contains(b.files, p) {
			b.files = append(b.files, p)
		}
	}
	// addFile adds p, and what it points to if it is a link.
	addFile := func(p string) (real string, ok bool) {
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			return "", false
		}
		if real == "/dev/null" {
			b.masked = true
			return "", false
		}
		if fi, err := os.Stat(real); err != nil || !fi.Mode().IsRegular() {
			return "", false
		}
		add(p)
		add(real)
		return real, true
	}

	for _, kind := range []string{"wants", "requires"} {
		links, _ := filepath.Glob(filepath.Join(root, "etc/systemd/system/*."+kind, serviceUnit))
		for _, l := range links {
			add(l)
		}
	}
	if len(b.files) == 0 {
		return b
	}
	for _, dir := range unitDirs {
		confs := []string{filepath.Join(root, dir, serviceUnit)}
		dropins := filepath.Join(root, dir, serviceUnit+".d")
		if fi, err := os.Stat(dropins); err == nil && fi.IsDir() {
			add(dropins) // covers everything in it
			more, _ := filepath.Glob(filepath.Join(dropins, "*.conf"))
			confs = append(confs, more...)
		}
		for _, conf := range confs {
			real, ok := addFile(conf)
			if !ok {
				continue
			}
			if exe := execStart(real); exe != "" {
				addFile(filepath.Join(root, exe))
			}
		}
	}
	return b
}

// execStart returns the program a unit file runs, or "".
func execStart(unit string) string {
	data, err := os.ReadFile(unit)
	if err != nil {
		return ""
	}
	exe := ""
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ExecStart="); ok {
			v = strings.TrimLeft(strings.TrimSpace(v), "@-:+!|") // systemd's prefixes
			if strings.HasPrefix(v, `"`) {
				if end := strings.IndexByte(v[1:], '"'); end >= 0 {
					exe = v[1 : 1+end]
					continue
				}
			}
			if f := strings.Fields(v); len(f) > 0 {
				exe = strings.TrimLeft(f[0], "@-:+!|") // systemd's prefixes
			}
		}
	}
	return exe
}

// guardBootDirs tells the kernel which folders an enabled boot service
// depends on: every folder above its files (and above the user database),
// and systemd's unit folders. Entries are only ever added.
func (d *daemon) guardBootDirs(mounts mountTable, starting bool) error {
	if d.bootRoot == "" || d.maps.dirs == nil {
		return nil
	}
	b := findBootService(d.bootRoot)
	if len(b.files) == 0 || b.masked {
		if starting {
			log.Printf("warning: the fsprotect service is not enabled: after a reboot NOTHING is protected. " +
				"Enable it with: sudo systemctl enable fsprotect && sudo fsprotect reload")
		}
		if len(b.files) == 0 {
			return nil
		}
	}
	nfiles := len(b.files)
	flags := map[string]uint8{}
	for _, dir := range unitDirs {
		p := filepath.Join(d.bootRoot, dir)
		// An absent folder could be created later, with a mask in it.
		if err := os.MkdirAll(p, 0o755); err != nil {
			log.Printf("warning: %v; a unit file created there could override the fsprotect service", err)
			continue
		}
		if real, err := filepath.EvalSymlinks(p); err == nil {
			flags[real] |= dirUnits
		}
	}
	for p := range flags {
		b.files = append(b.files, filepath.Join(p, serviceUnit))
	}
	for _, p := range append(b.files, d.dbPath) {
		for dir := filepath.Dir(p); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
			flags[dir] |= dirFixed
		}
	}
	for dir, f := range flags {
		key, err := inodeKeyFor(dir, mounts, true)
		if err != nil {
			return fmt.Errorf("guarding the boot service: %s: %w", dir, err)
		}
		if err := d.maps.dirs.Put(key, f); err != nil {
			return fmt.Errorf("guarding the boot service: %w", err)
		}
	}
	if starting {
		log.Printf("guarding the boot service against being disabled (%d files, %d folders)", nfiles, len(flags))
	}
	return nil
}
