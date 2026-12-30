package main

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// mountInfo is one line of /proc/self/mountinfo.
type mountInfo struct {
	ID, Parent   int
	Major, Minor uint32 // the superblock's device: what the kernel has in i_sb->s_dev
	MountPoint   string
	FSType       string
	Source       string
}

type mountTable map[int]mountInfo

func readMounts() (mountTable, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseMountInfo(bufio.NewScanner(f))
}

func parseMountInfo(sc *bufio.Scanner) (mountTable, error) {
	mounts := mountTable{}
	for sc.Scan() {
		// 36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue
		pre, post, ok := strings.Cut(sc.Text(), " - ")
		if !ok {
			continue
		}
		f, g := strings.Fields(pre), strings.Fields(post)
		if len(f) < 5 || len(g) < 2 {
			continue
		}
		id, err1 := strconv.Atoi(f[0])
		parent, err2 := strconv.Atoi(f[1])
		maj, min, ok := strings.Cut(f[2], ":")
		ma, err3 := strconv.ParseUint(maj, 10, 32)
		mi, err4 := strconv.ParseUint(min, 10, 32)
		if !ok || errors.Join(err1, err2, err3, err4) != nil {
			continue
		}
		mounts[id] = mountInfo{
			ID: id, Parent: parent, Major: uint32(ma), Minor: uint32(mi),
			MountPoint: unescapeMount(f[4]), FSType: g[0], Source: unescapeMount(g[1]),
		}
	}
	return mounts, sc.Err()
}

// unescapeMount undoes the octal escapes (\040 for space, ...) of mountinfo.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// kdev builds the kernel's internal dev_t (MAJOR<<20 | MINOR).
func kdev(major, minor uint32) uint64 {
	return uint64(major)<<20 | uint64(minor)
}

// inodeKeyFor returns the (superblock device, inode) the BPF side sees for
// path. The device comes from the path's mount in mountinfo, which is the
// superblock's own device even where stat() reports another (btrfs subvolumes).
func inodeKeyFor(path string, mounts mountTable, follow bool) (ProtectorInodeKey, error) {
	flags := unix.AT_SYMLINK_NOFOLLOW
	if follow {
		flags = 0
	}
	var stx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, flags, unix.STATX_INO|unix.STATX_MNT_ID, &stx); err != nil {
		return ProtectorInodeKey{}, err
	}
	if stx.Mask&unix.STATX_MNT_ID == 0 {
		return ProtectorInodeKey{}, fmt.Errorf("%s: the kernel reported no mount id (needs Linux 5.8+)", path)
	}
	m, ok := mounts[int(stx.Mnt_id)]
	if !ok {
		return ProtectorInodeKey{}, fmt.Errorf("%s: mount %d is not in mountinfo", path, stx.Mnt_id)
	}
	return ProtectorInodeKey{Dev: kdev(m.Major, m.Minor), Ino: stx.Ino}, nil
}

// mountChain returns the id of the mount holding path and of every mount
// above it, up to the root of the mount namespace.
func mountChain(path string, mounts mountTable) ([]int, error) {
	var stx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_MNT_ID, &stx); err != nil {
		return nil, err
	}
	if stx.Mask&unix.STATX_MNT_ID == 0 {
		return nil, fmt.Errorf("%s: the kernel reported no mount id (needs Linux 5.8+)", path)
	}
	id := int(stx.Mnt_id)
	var chain []int
	seen := map[int]bool{}
	for !seen[id] {
		m, ok := mounts[id]
		if !ok {
			break
		}
		seen[id] = true
		chain = append(chain, id)
		id = m.Parent
	}
	if len(chain) == 0 {
		return nil, fmt.Errorf("mount %d of %s not found in mountinfo", id, path)
	}
	return chain, nil
}

// mountpointKeys returns, for each mount in chain below the namespace root,
// the inode of the folder it is mounted on. That folder is hidden under the
// mount, so it is looked up in a detached copy of the parent mount made
// without its submounts.
func mountpointKeys(chain []int, mounts mountTable) ([]ProtectorInodeKey, error) {
	var keys []ProtectorInodeKey
	for _, id := range chain {
		m := mounts[id]
		p, ok := mounts[m.Parent]
		if !ok || p.ID == m.ID {
			continue // the namespace root
		}
		rel, err := filepath.Rel(p.MountPoint, m.MountPoint)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			return keys, fmt.Errorf("mount %s is not below its parent %s", m.MountPoint, p.MountPoint)
		}
		fd, err := unix.OpenTree(unix.AT_FDCWD, p.MountPoint, unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC)
		if err != nil {
			return keys, fmt.Errorf("copying mount %s: %w", p.MountPoint, err)
		}
		var stx unix.Statx_t
		err = unix.Statx(fd, rel, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT, unix.STATX_INO, &stx)
		unix.Close(fd)
		if err != nil {
			return keys, fmt.Errorf("finding the folder under %s: %w", m.MountPoint, err)
		}
		keys = append(keys, ProtectorInodeKey{Dev: kdev(p.Major, p.Minor), Ino: stx.Ino})
	}
	return keys, nil
}

// nestedMounts returns the mount points strictly inside root.
func nestedMounts(root string, mounts mountTable) []string {
	prefix := strings.TrimSuffix(root, "/") + "/"
	var out []string
	for _, m := range mounts {
		if strings.HasPrefix(m.MountPoint, prefix) {
			out = append(out, m.MountPoint)
		}
	}
	return out
}

// scanLinkedFiles calls add for every non-directory under root that has more
// than one hard link, so the file stays protected under its other names.
func scanLinkedFiles(root string, mounts mountTable, add func(ProtectorInodeKey)) int {
	n := 0
	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			log.Printf("warning: scanning %s: %v", path, err)
			if d != nil && d.IsDir() && path != root {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Nlink < 2 {
			return nil
		}
		key, err := inodeKeyFor(path, mounts, false)
		if err != nil {
			return nil
		}
		add(key)
		n++
		return nil
	})
	return n
}

// blockDeviceStack returns the block devices (kernel dev_t -> name) that hold
// the filesystem of mount m: its own device, the whole disk of a partition,
// and the devices underneath device-mapper/RAID layers.
func blockDeviceStack(m mountInfo) map[uint32]string {
	out := map[uint32]string{}
	start := fmt.Sprintf("%d:%d", m.Major, m.Minor)
	if _, err := os.Stat("/sys/dev/block/" + start); err != nil {
		// No block device behind the superblock id (btrfs, for one): use the
		// mount source, if it is a block device.
		var st unix.Stat_t
		if !strings.HasPrefix(m.Source, "/dev/") || unix.Stat(m.Source, &st) != nil ||
			st.Mode&unix.S_IFMT != unix.S_IFBLK {
			return out
		}
		start = fmt.Sprintf("%d:%d", unix.Major(st.Rdev), unix.Minor(st.Rdev))
	}

	var visit func(majmin string)
	visit = func(majmin string) {
		dir, err := filepath.EvalSymlinks("/sys/dev/block/" + majmin)
		if err != nil {
			return
		}
		maj, min, ok := strings.Cut(majmin, ":")
		ma, err1 := strconv.ParseUint(maj, 10, 32)
		mi, err2 := strconv.ParseUint(min, 10, 32)
		if !ok || err1 != nil || err2 != nil {
			return
		}
		key := uint32(kdev(uint32(ma), uint32(mi)))
		if _, done := out[key]; done {
			return
		}
		out[key] = filepath.Base(dir)

		if _, err := os.Stat(filepath.Join(dir, "partition")); err == nil {
			if b, err := os.ReadFile(filepath.Join(filepath.Dir(dir), "dev")); err == nil {
				visit(strings.TrimSpace(string(b)))
			}
		}
		slaves, _ := os.ReadDir(filepath.Join(dir, "slaves"))
		for _, s := range slaves {
			if b, err := os.ReadFile(filepath.Join("/sys/class/block", s.Name(), "dev")); err == nil {
				visit(strings.TrimSpace(string(b)))
			}
		}
	}
	visit(start)
	if m.FSType == "btrfs" { // a btrfs filesystem can span several devices
		for _, mm := range btrfsMembers(start) {
			visit(mm)
		}
	}
	return out
}

// btrfsMembers returns the devices (major:minor) of the btrfs filesystem
// that has device majmin.
func btrfsMembers(majmin string) []string {
	dirs, _ := filepath.Glob("/sys/fs/btrfs/*/devices")
	for _, dir := range dirs {
		ents, _ := os.ReadDir(dir)
		var devs []string
		found := false
		for _, e := range ents {
			b, err := os.ReadFile(filepath.Join(dir, e.Name(), "dev"))
			if err != nil {
				continue
			}
			mm := strings.TrimSpace(string(b))
			devs = append(devs, mm)
			found = found || mm == majmin
		}
		if found {
			return devs
		}
	}
	return nil
}
