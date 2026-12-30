package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

var (
	tInt  = &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	tUint = &btf.Int{Name: "unsigned int", Size: 4}
	tMode = &btf.Typedef{Name: "umode_t", Type: &btf.Int{Name: "short unsigned int", Size: 2}}
	tDev  = &btf.Typedef{Name: "dev_t", Type: tUint}
	tBool = &btf.Int{Name: "_Bool", Size: 1, Encoding: btf.Bool}
)

func ptrTo(t btf.Type) btf.Type { return &btf.Pointer{Target: t} }
func st(name string) btf.Type   { return ptrTo(&btf.Struct{Name: name}) }
func un(name string) btf.Type   { return ptrTo(&btf.Union{Name: name}) }
func arg(name string, t btf.Type) btf.FuncParam {
	return btf.FuncParam{Name: name, Type: t}
}
func anon(t btf.Type) btf.FuncParam { return btf.FuncParam{Type: t} }

// linux517 is every hook as Linux 5.17 declares it (tracepoints without
// their data pointer, as the program's context holds them).
func linux517() map[string][]btf.FuncParam {
	dir, dentry, inode := arg("dir", st("inode")), arg("dentry", st("dentry")), arg("inode", st("inode"))
	return map[string][]btf.FuncParam{
		"file_open":           {arg("file", st("file"))},
		"inode_unlink":        {dir, dentry},
		"inode_rmdir":         {dir, dentry},
		"inode_rename":        {arg("old_dir", st("inode")), arg("old_dentry", st("dentry")), arg("new_dir", st("inode")), arg("new_dentry", st("dentry"))},
		"inode_setattr":       {dentry, arg("attr", st("iattr"))},
		"inode_create":        {dir, dentry, arg("mode", tMode)},
		"inode_mkdir":         {dir, dentry, arg("mode", tMode)},
		"inode_link":          {arg("old_dentry", st("dentry")), dir, arg("new_dentry", st("dentry"))},
		"inode_free_security": {inode},
		"inode_symlink":       {dir, dentry, arg("old_name", ptrTo(&btf.Const{Type: &btf.Int{Name: "char", Size: 1}}))},
		"inode_mknod":         {dir, dentry, arg("mode", tMode), arg("dev", tDev)},
		"task_kill":           {arg("p", st("task_struct")), arg("info", st("kernel_siginfo")), arg("sig", tInt), arg("cred", ptrTo(&btf.Const{Type: &btf.Struct{Name: "cred"}}))},
		"ptrace_access_check": {arg("child", st("task_struct")), arg("mode", tUint)},
		"bpf":                 {arg("cmd", tInt), arg("attr", un("bpf_attr")), arg("size", tUint)},
		"inode_permission":    {inode, arg("mask", tInt)},
		"sb_umount":           {arg("mnt", st("vfsmount")), arg("flags", tInt)},
		"sched_process_fork":  {anon(st("task_struct")), anon(st("task_struct"))},
		"sched_process_exit":  {anon(st("task_struct"))},
		"task_setrlimit":      {arg("p", st("task_struct")), arg("resource", tUint), arg("new_rlim", st("rlimit"))},
		"sb_mount":            {arg("dev_name", ptrTo(&btf.Const{Type: &btf.Int{Name: "char", Size: 1}})), arg("path", ptrTo(&btf.Const{Type: &btf.Struct{Name: "path"}})), arg("type", ptrTo(&btf.Const{Type: &btf.Int{Name: "char", Size: 1}})), arg("flags", &btf.Int{Name: "long unsigned int", Size: 8}), arg("data", ptrTo(&btf.Void{}))},
		"move_mount":          {arg("from_path", ptrTo(&btf.Const{Type: &btf.Struct{Name: "path"}})), arg("to_path", ptrTo(&btf.Const{Type: &btf.Struct{Name: "path"}}))},
		"unix_stream_connect": {arg("sock", st("sock")), arg("other", st("sock")), arg("newsk", st("sock"))},
		"unix_may_send":       {arg("sock", st("socket")), arg("other", st("socket"))},
	}
}

func fakeKernel(hooks map[string][]btf.FuncParam) func(*ebpf.ProgramSpec) ([]btf.FuncParam, error) {
	return func(p *ebpf.ProgramSpec) ([]btf.FuncParam, error) {
		ps, ok := hooks[p.AttachTo]
		if !ok {
			return nil, errors.New("this kernel has no such LSM hook")
		}
		return ps, nil
	}
}

func loadSpec(t *testing.T) *ebpf.CollectionSpec {
	t.Helper()
	spec, err := LoadProtector()
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// Every arg_* constant in the programs is in hookArgs and the other way
// round, and every hook a program attaches to has its arguments listed.
func TestHookArgsMatchPrograms(t *testing.T) {
	spec := loadSpec(t)
	listed := map[string]bool{}
	hooks := map[string]bool{}
	for _, a := range hookArgs {
		listed[a.constant()] = true
		hooks[a.hook] = true
		if _, ok := spec.Variables[a.constant()]; !ok {
			t.Errorf("hookArgs has %s, the programs don't", a.constant())
		}
	}
	for name := range spec.Variables {
		if strings.HasPrefix(name, "arg_") && !listed[name] {
			t.Errorf("the programs have %s, hookArgs doesn't", name)
		}
	}
	for _, p := range spec.Programs {
		if !hooks[p.AttachTo] {
			t.Errorf("program %s attaches to %s, which hookArgs doesn't cover", p.Name, p.AttachTo)
		}
	}
}

// On the kernel running the tests, the located positions are the defaults
// written into protector.bpf.c (Linux 7.0's layout) when it is that kernel,
// and in any case every argument is found through the real BTF lookups.
func TestLocateHookArgsOnThisKernel(t *testing.T) {
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		t.Skipf("no kernel BTF: %v", err)
	}
	spec := loadSpec(t)
	pos, layouts, err := locateHookArgs(spec, func(p *ebpf.ProgramSpec) ([]btf.FuncParam, error) {
		return hookParams(kernel, p)
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pos) != len(hookArgs) || len(layouts) != len(spec.Programs) {
		t.Fatalf("located %d of %d args, %d of %d hooks", len(pos), len(hookArgs), len(layouts), len(spec.Programs))
	}
	var fn *btf.Func
	if kernel.TypeByName("bpf_lsm_inode_setattr", &fn) != nil || len(fn.Type.(*btf.FuncProto).Params) != 3 {
		return // not a 7.0-style kernel; the defaults needn't match
	}
	for name, got := range pos {
		var def uint32
		if err := spec.Variables[name].Get(&def); err != nil {
			t.Fatal(err)
		}
		if got != def {
			t.Errorf("%s: kernel has it at %d, protector.bpf.c defaults to %d", name, got, def)
		}
	}
}

func TestLocateHookArgsOldKernel(t *testing.T) {
	pos, _, err := locateHookArgs(loadSpec(t), fakeKernel(linux517()))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]uint32{
		"arg_inode_setattr_dentry":      0, // no idmap before 6.9
		"arg_inode_setattr_attr":        1,
		"arg_bpf_cmd":                   0,
		"arg_bpf_attr":                  1,
		"arg_sched_process_exit_p":      0,
		"arg_sched_process_fork_parent": 0, // tracepoints have no names:
		"arg_sched_process_fork_child":  1, // found by type and order
		"arg_inode_rename_old_dentry":   1,
		"arg_inode_rename_new_dentry":   3,
		"arg_inode_link_new_dentry":     2,
		"arg_task_kill_sig":             2,
		"arg_ptrace_access_check_mode":  1,
	}
	for name, w := range want {
		if pos[name] != w {
			t.Errorf("%s = %d, want %d", name, pos[name], w)
		}
	}
}

// What later kernels might do: insert or append arguments, rename one,
// drop a hook.
func TestLocateHookArgsChangedKernel(t *testing.T) {
	spec := loadSpec(t)
	idmap := arg("idmap", st("mnt_idmap"))

	k := linux517()
	k["inode_unlink"] = []btf.FuncParam{idmap, arg("dir", st("inode")), arg("dentry", st("dentry"))}
	k["inode_setattr"] = []btf.FuncParam{idmap, arg("dentry", st("dentry")), arg("iattr", st("iattr"))} // renamed
	k["sched_process_exit"] = []btf.FuncParam{anon(st("task_struct")), anon(tBool)}
	k["bpf"] = append(k["bpf"], arg("kernel", tBool))
	pos, _, err := locateHookArgs(spec, fakeKernel(k))
	if err != nil {
		t.Fatal(err)
	}
	if pos["arg_inode_unlink_dentry"] != 2 || pos["arg_inode_setattr_dentry"] != 1 || pos["arg_inode_setattr_attr"] != 2 || pos["arg_sched_process_exit_p"] != 0 {
		t.Fatalf("positions %v", pos)
	}

	k = linux517()
	delete(k, "inode_free_security")
	k["task_kill"] = []btf.FuncParam{arg("p", st("task_struct")), arg("info", st("kernel_siginfo"))}
	_, _, err = locateHookArgs(spec, fakeKernel(k))
	if err == nil || !strings.Contains(err.Error(), "inode_free_security: this kernel has no such LSM hook") ||
		!strings.Contains(err.Error(), `task_kill: no int parameter "sig"`) {
		t.Fatalf("err = %v", err)
	}

	k = linux517()
	many := []btf.FuncParam{}
	for range maxHookArgs {
		many = append(many, arg("x", tInt))
	}
	k["file_open"] = append(many, arg("file", st("file")))
	if _, _, err = locateHookArgs(spec, fakeKernel(k)); err == nil || !strings.Contains(err.Error(), "reads only the first") {
		t.Fatalf("err = %v", err)
	}
}

func TestTypeString(t *testing.T) {
	for _, c := range []struct {
		t    btf.Type
		want string
	}{
		{st("dentry"), "struct dentry *"},
		{un("bpf_attr"), "union bpf_attr *"},
		{tMode, "short unsigned int"},
		{ptrTo(&btf.Const{Type: &btf.Int{Name: "char"}}), "char *"},
		{ptrTo(&btf.Void{}), "void *"},
	} {
		if got := typeString(c.t); got != c.want {
			t.Errorf("typeString = %q, want %q", got, c.want)
		}
	}
}

func TestCheckLSMAndLockdown(t *testing.T) {
	dir := t.TempDir()
	oldLSM, oldLockdown := lsmFile, lockdownFile
	t.Cleanup(func() { lsmFile, lockdownFile = oldLSM, oldLockdown })
	lsmFile = filepath.Join(dir, "lsm")
	lockdownFile = filepath.Join(dir, "lockdown")

	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(lsmFile, "lockdown,capability,yama,apparmor\n")
	if _, _, err := checkLSMActive(); err == nil || !strings.Contains(err.Error(), "lsm=lockdown,capability,yama,apparmor,bpf") {
		t.Fatalf("no bpf: %v", err)
	}
	write(lsmFile, "lockdown,capability,bpf,ima\n")
	if _, info, err := checkLSMActive(); err != nil || info != "yes" {
		t.Fatalf("with bpf: %q %v", info, err)
	}

	if _, info, err := checkLockdown(); err != nil || info != "not built in" {
		t.Fatalf("no lockdown file: %q %v", info, err)
	}
	write(lockdownFile, "none [integrity] confidentiality\n")
	if _, info, err := checkLockdown(); err != nil || info != "integrity" {
		t.Fatalf("integrity: %q %v", info, err)
	}
	write(lockdownFile, "none integrity [confidentiality]\n")
	if _, _, err := checkLockdown(); err == nil {
		t.Fatal("confidentiality accepted")
	}
}

func TestCheckKernelWithoutBTF(t *testing.T) {
	old := loadKernelBTF
	t.Cleanup(func() { loadKernelBTF = old })
	loadKernelBTF = func() (*btf.Spec, error) { return nil, os.ErrNotExist }

	r := checkKernel(loadSpec(t))
	if err := r.err(); err == nil || !strings.Contains(err.Error(), "CONFIG_DEBUG_INFO_BTF") {
		t.Fatalf("err = %v", err)
	}
}

func TestCheckKernelHere(t *testing.T) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		t.Skip("no kernel BTF")
	}
	r := checkKernel(loadSpec(t))
	for _, c := range r.checks {
		t.Logf("%-32s info=%q err=%v", c.what, c.info, c.err)
	}
	if r.args == nil {
		t.Fatal("hook arguments not located")
	}
}

// buildSyntheticBTF creates a minimal kernel BTF Spec with the requested
// bpf_func_id / bpf_map_type values and hook definitions for testing
// selectKernelSpec and checkKernel across older and newer kernels.
func buildSyntheticBTF(t *testing.T, withLoop, withRingbuf bool, hooks map[string][]btf.FuncParam) *btf.Spec {
	t.Helper()
	b, err := btf.NewBuilder(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var funcVals []btf.EnumValue
	funcVals = append(funcVals, btf.EnumValue{Name: "BPF_FUNC_unspec", Value: 0})
	if withLoop {
		funcVals = append(funcVals, btf.EnumValue{Name: "BPF_FUNC_loop", Value: 181})
	}
	if _, err := b.Add(&btf.Enum{Name: "bpf_func_id", Size: 4, Values: funcVals}); err != nil {
		t.Fatal(err)
	}
	var mapVals []btf.EnumValue
	mapVals = append(mapVals, btf.EnumValue{Name: "BPF_MAP_TYPE_HASH", Value: 1})
	if withRingbuf {
		mapVals = append(mapVals, btf.EnumValue{Name: "BPF_MAP_TYPE_RINGBUF", Value: 27})
	}
	if _, err := b.Add(&btf.Enum{Name: "bpf_map_type", Size: 4, Values: mapVals}); err != nil {
		t.Fatal(err)
	}

	for name, params := range hooks {
		if strings.HasPrefix(name, "sched_") {
			tpParams := append([]btf.FuncParam{{Name: "__data", Type: ptrTo(&btf.Void{})}}, params...)
			td := &btf.Typedef{
				Name: "btf_trace_" + name,
				Type: ptrTo(&btf.FuncProto{Return: &btf.Void{}, Params: tpParams}),
			}
			if _, err := b.Add(td); err != nil {
				t.Fatal(err)
			}
		} else {
			fn := &btf.Func{
				Name:    "bpf_lsm_" + name,
				Type:    &btf.FuncProto{Return: tInt, Params: params},
				Linkage: btf.StaticFunc,
			}
			if _, err := b.Add(fn); err != nil {
				t.Fatal(err)
			}
		}
	}

	raw, err := b.Marshal(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := btf.LoadSplitSpecFromReader(bytes.NewReader(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func TestLegacySpecAndCrossKernelSelection(t *testing.T) {
	legacySpec, err := LoadProtectorLegacy()
	if err != nil {
		t.Fatalf("LoadProtectorLegacy: %v", err)
	}
	modernSpec := loadSpec(t)
	if len(legacySpec.Programs) != len(modernSpec.Programs) {
		t.Fatalf("legacy has %d programs, modern has %d", len(legacySpec.Programs), len(modernSpec.Programs))
	}
	for _, a := range hookArgs {
		if _, ok := legacySpec.Variables[a.constant()]; !ok {
			t.Errorf("legacy spec missing %s", a.constant())
		}
	}
	// daemon.load sets these in whichever build it loads.
	for name, val := range map[string]any{"pin_dev": uint64(1), "pin_ino": uint64(2), "arg_inode_setattr_dentry": uint32(0)} {
		v, ok := legacySpec.Variables[name]
		if !ok {
			t.Fatalf("legacy spec has no %s", name)
		}
		if err := v.Set(val); err != nil {
			t.Fatalf("setting %s on the legacy spec: %v", name, err)
		}
	}

	dir := t.TempDir()
	oldLSM, oldLockdown, oldBTF := lsmFile, lockdownFile, loadKernelBTF
	t.Cleanup(func() { lsmFile, lockdownFile, loadKernelBTF = oldLSM, oldLockdown, oldBTF })
	lsmFile = filepath.Join(dir, "lsm")
	lockdownFile = filepath.Join(dir, "lockdown")
	if err := os.WriteFile(lsmFile, []byte("lockdown,capability,bpf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockdownFile, []byte("[none] integrity\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Older kernel (5.10 / 5.15 style: ringbuf present, no bpf_loop, 2-arg inode_setattr):
	oldBTFSynth := buildSyntheticBTF(t, false, true, linux517())
	loadKernelBTF = func() (*btf.Spec, error) { return oldBTFSynth, nil }
	spec, kr, legacy, err := selectKernelSpec()
	if err != nil {
		t.Fatalf("selectKernelSpec legacy: %v", err)
	}
	if !legacy {
		t.Fatal("expected legacy=true when kernel lacks BPF_FUNC_loop")
	}
	if err := kr.err(); err != nil {
		t.Fatalf("expected legacy kernel report to pass, got: %v", err)
	}
	if kr.args["arg_inode_setattr_dentry"] != 0 || len(spec.Programs) != len((&daemon{}).hooks()) {
		t.Fatalf("unexpected legacy args/progs: %v (%d)", kr.args["arg_inode_setattr_dentry"], len(spec.Programs))
	}

	// Modern kernel (5.17+ / 7.0+ style: ringbuf + bpf_loop + idmap):
	newHooks := linux517()
	newHooks["inode_setattr"] = []btf.FuncParam{arg("idmap", st("mnt_idmap")), arg("dentry", st("dentry")), arg("attr", st("iattr"))}
	newHooks["bpf"] = append(newHooks["bpf"], arg("kernel", tBool))
	newBTFSynth := buildSyntheticBTF(t, true, true, newHooks)
	loadKernelBTF = func() (*btf.Spec, error) { return newBTFSynth, nil }
	_, kr, legacy, err = selectKernelSpec()
	if err != nil {
		t.Fatalf("selectKernelSpec modern: %v", err)
	}
	if legacy {
		t.Fatal("expected legacy=false when kernel has BPF_FUNC_loop")
	}
	if err := kr.err(); err != nil {
		t.Fatalf("expected modern kernel report to pass, got: %v", err)
	}
	if kr.args["arg_inode_setattr_dentry"] != 1 {
		t.Fatalf("expected arg_inode_setattr_dentry=1 on modern kernel, got %d", kr.args["arg_inode_setattr_dentry"])
	}

	// Too-old kernel (5.7 style: no BPF_MAP_TYPE_RINGBUF):
	tooOldBTF := buildSyntheticBTF(t, false, false, linux517())
	loadKernelBTF = func() (*btf.Spec, error) { return tooOldBTF, nil }
	_, kr, _, err = selectKernelSpec()
	if err != nil {
		t.Fatalf("selectKernelSpec 5.7: %v", err)
	}
	if err := kr.err(); err == nil || !strings.Contains(err.Error(), "5.8") {
		t.Fatalf("expected >= 5.8 error on 5.7 kernel, got: %v", err)
	}
}
