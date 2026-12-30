package main

// Kernel support: what fsprotect needs from the running kernel, and where
// that kernel's hooks keep the arguments the eBPF programs read.
//
// One binary runs on older and newer kernels alike (Linux 5.8 through 7.0+):
//   - Field offsets inside kernel structs are fixed up at load time by CO-RE.
//   - Hook argument positions are discovered in the running kernel's BTF and
//     passed as frozen constants (arg_* variables in protector.bpf.c).
//   - Kernels >= 5.17 use bpf_loop() (256-level walk); kernels 5.8-5.16 without
//     bpf_loop automatically use the bounded-loop variant (48-level walk).

import (
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

// hookArg is one argument an eBPF program reads.
type hookArg struct {
	hook string // LSM hook or tracepoint, as in the program's SEC()
	name string // parameter name; LSM hooks have names, tracepoints don't
	typ  string // parameter type, as typeString prints it
	nth  int    // without that name: the nth parameter of this type
}

// constant is the program variable that holds a's position.
func (a hookArg) constant() string { return "arg_" + a.hook + "_" + a.name }

// hookArgs lists every argument the programs read. Each has an
// arg_<hook>_<name> constant in protector.bpf.c.
var hookArgs = []hookArg{
	{"file_open", "file", "struct file *", 0},
	{"inode_unlink", "dentry", "struct dentry *", 0},
	{"inode_rmdir", "dentry", "struct dentry *", 0},
	{"inode_rename", "old_dentry", "struct dentry *", 0},
	{"inode_rename", "new_dentry", "struct dentry *", 1},
	{"inode_setattr", "dentry", "struct dentry *", 0},
	{"inode_setattr", "attr", "struct iattr *", 0},
	{"inode_create", "dentry", "struct dentry *", 0},
	{"inode_mkdir", "dentry", "struct dentry *", 0},
	{"inode_link", "old_dentry", "struct dentry *", 0},
	{"inode_link", "new_dentry", "struct dentry *", 1},
	{"inode_free_security", "inode", "struct inode *", 0},
	{"inode_symlink", "dentry", "struct dentry *", 0},
	{"inode_mknod", "dentry", "struct dentry *", 0},
	{"task_kill", "p", "struct task_struct *", 0},
	{"task_kill", "sig", "int", 0},
	{"ptrace_access_check", "child", "struct task_struct *", 0},
	{"ptrace_access_check", "mode", "unsigned int", 0},
	{"bpf", "cmd", "int", 0},
	{"bpf", "attr", "union bpf_attr *", 0},
	{"inode_permission", "inode", "struct inode *", 0},
	{"inode_permission", "mask", "int", 0},
	{"sb_umount", "mnt", "struct vfsmount *", 0},
	{"sched_process_fork", "parent", "struct task_struct *", 0},
	{"sched_process_fork", "child", "struct task_struct *", 1},
	{"sched_process_exit", "p", "struct task_struct *", 0},
	{"task_setrlimit", "p", "struct task_struct *", 0},
	{"sb_mount", "path", "struct path *", 0},
	{"move_mount", "to_path", "struct path *", 1},
	{"unix_stream_connect", "other", "struct sock *", 1},
	{"unix_may_send", "other", "struct socket *", 1},
}

// btfIDConsts are program constants that hold the kernel BTF id of a
// function: guard_bpf refuses programs aimed at these.
var btfIDConsts = map[string]string{
	"btf_id_security_bpf": "security_bpf",
	"btf_id_bpf_lsm_bpf":  "bpf_lsm_bpf",
}

// maxHookArgs is MAX_HOOK_ARGS in protector.bpf.c: hook_arg reads positions
// below it.
const maxHookArgs = 8

const minKernel = "5.8" // BPF LSM + BPF_MAP_TYPE_RINGBUF

// Files the checks read; tests point them elsewhere.
var (
	lsmFile       = "/sys/kernel/security/lsm"
	lockdownFile  = "/sys/kernel/security/lockdown"
	loadKernelBTF = btf.LoadKernelSpec
)

// typeString names t the way C would, without typedefs and qualifiers:
// "struct dentry *", "unsigned int".
func typeString(t btf.Type) string {
	switch t := btf.UnderlyingType(t).(type) {
	case *btf.Pointer:
		return typeString(t.Target) + " *"
	case *btf.Struct:
		return "struct " + t.Name
	case *btf.Union:
		return "union " + t.Name
	case *btf.Enum:
		return "enum " + t.Name
	case *btf.Int:
		return t.Name
	case *btf.Void:
		return "void"
	default:
		return fmt.Sprintf("%T", t)
	}
}

// locateArg returns a's position among params: the parameter with its name
// and type, or else the nth parameter of its type.
func locateArg(a hookArg, params []btf.FuncParam) (int, error) {
	byType := []int{}
	for i, p := range params {
		if typeString(p.Type) != a.typ {
			continue
		}
		if p.Name == a.name {
			return i, nil
		}
		byType = append(byType, i)
	}
	if a.nth < len(byType) {
		return byType[a.nth], nil
	}
	return -1, fmt.Errorf("no %s parameter %q", a.typ, a.name)
}

// hookParams returns the parameters of what prog attaches to, in the order
// its context holds them.
func hookParams(kernel *btf.Spec, prog *ebpf.ProgramSpec) ([]btf.FuncParam, error) {
	switch prog.Type {
	case ebpf.LSM:
		var fn *btf.Func
		if err := kernel.TypeByName("bpf_lsm_"+prog.AttachTo, &fn); err != nil {
			return nil, errors.New("this kernel has no such hook")
		}
		proto, ok := fn.Type.(*btf.FuncProto)
		if !ok {
			return nil, fmt.Errorf("bpf_lsm_%s is not a function", prog.AttachTo)
		}
		return proto.Params, nil
	case ebpf.Tracing:
		var td *btf.Typedef
		if err := kernel.TypeByName("btf_trace_"+prog.AttachTo, &td); err != nil {
			return nil, errors.New("this kernel has no such tracepoint")
		}
		ptr, ok := btf.UnderlyingType(td.Type).(*btf.Pointer)
		if !ok {
			return nil, fmt.Errorf("btf_trace_%s is not a function pointer", prog.AttachTo)
		}
		proto, ok := ptr.Target.(*btf.FuncProto)
		if !ok || len(proto.Params) == 0 {
			return nil, fmt.Errorf("btf_trace_%s is not a function pointer", prog.AttachTo)
		}
		// The first parameter is the tracepoint's own data, which the
		// program's context leaves out.
		return proto.Params[1:], nil
	}
	return nil, fmt.Errorf("unexpected program type %v", prog.Type)
}

// locateHookArgs finds every argument the programs in spec read, using
// params to get each hook's parameters. It returns the position for each
// arg_* constant, and how each hook's parameters look on this kernel.
func locateHookArgs(spec *ebpf.CollectionSpec, params func(*ebpf.ProgramSpec) ([]btf.FuncParam, error)) (map[string]uint32, []string, error) {
	pos := map[string]uint32{}
	var layouts []string
	var errs []string
	for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
		prog := spec.Programs[name]
		ps, err := params(prog)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", prog.AttachTo, err))
			continue
		}
		names := make([]string, len(ps))
		for i, p := range ps {
			names[i] = p.Name
			if names[i] == "" {
				names[i] = typeString(p.Type)
			}
		}
		layouts = append(layouts, fmt.Sprintf("%s(%s)", prog.AttachTo, strings.Join(names, ", ")))
		for _, a := range hookArgs {
			if a.hook != prog.AttachTo {
				continue
			}
			i, err := locateArg(a, ps)
			if err == nil && i >= maxHookArgs {
				err = fmt.Errorf("parameter %q is number %d; fsprotect reads only the first %d", a.name, i+1, maxHookArgs)
			}
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", prog.AttachTo, err))
				continue
			}
			pos[a.constant()] = uint32(i)
		}
	}
	if len(errs) > 0 {
		return nil, layouts, fmt.Errorf("the kernel's hooks differ from what fsprotect knows: %s", strings.Join(errs, "; "))
	}
	return pos, layouts, nil
}

// kernelCheck is one requirement and whether this kernel meets it.
type kernelCheck struct {
	what string
	info string // shown when met
	err  error  // why not, and how to fix it
}

type kernelReport struct {
	release, machine string
	checks           []kernelCheck
	args             map[string]uint32 // arg_* constant -> position
	layouts          []string
}

func (r *kernelReport) add(what, info string, err error) {
	r.checks = append(r.checks, kernelCheck{what, info, err})
}

// err returns nil if fsprotect can run on this kernel.
func (r *kernelReport) err() error {
	var msgs []string
	for _, c := range r.checks {
		if c.err != nil {
			msgs = append(msgs, c.what+": "+c.err.Error())
		}
	}
	if len(msgs) == 0 {
		return nil
	}
	return fmt.Errorf("kernel %s can't run fsprotect:\n  %s", r.release, strings.Join(msgs, "\n  "))
}

func kernelHasEnum(kernel *btf.Spec, enumName, valName string, defaultIfMissing bool) bool {
	var e *btf.Enum
	if kernel.TypeByName(enumName, &e) != nil {
		return defaultIfMissing
	}
	for _, v := range e.Values {
		if v.Name == valName {
			return true
		}
	}
	return false
}

func kernelHasBPFLoop(kernel *btf.Spec) bool {
	return kernelHasEnum(kernel, "bpf_func_id", "BPF_FUNC_loop", false)
}

func kernelHasRingbuf(kernel *btf.Spec) bool {
	return kernelHasEnum(kernel, "bpf_map_type", "BPF_MAP_TYPE_RINGBUF", true)
}

// selectKernelSpec picks the eBPF object matching the running kernel
// (bpf_loop on 5.17+, or the bounded-loop legacy build on 5.8-5.16) and
// validates kernel requirements and hook argument locations.
func selectKernelSpec() (*ebpf.CollectionSpec, *kernelReport, bool, error) {
	legacy := false
	if kernel, err := loadKernelBTF(); err == nil && !kernelHasBPFLoop(kernel) {
		legacy = true
	}
	var spec *ebpf.CollectionSpec
	var err error
	if legacy {
		spec, err = LoadProtectorLegacy()
	} else {
		spec, err = LoadProtector()
	}
	if err != nil {
		return nil, nil, legacy, err
	}
	return spec, checkKernel(spec), legacy, nil
}

// checkKernel tests every requirement fsprotect has of the running kernel,
// and locates the hook arguments the programs in spec read. It needs no
// privileges and changes nothing.
func checkKernel(spec *ebpf.CollectionSpec) *kernelReport {
	r := &kernelReport{release: "unknown", machine: "unknown"}
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		r.release = unix.ByteSliceToString(u.Release[:])
		r.machine = unix.ByteSliceToString(u.Machine[:])
	}

	kernel, err := loadKernelBTF()
	if err != nil {
		r.add("kernel type information", "",
			fmt.Errorf("not available (%v); the kernel must be built with CONFIG_DEBUG_INFO_BTF=y", err))
		return r
	}
	r.add("kernel type information", "available", nil)

	var fn *btf.Func
	if err := kernel.TypeByName("bpf_lsm_file_open", &fn); err != nil {
		r.add("kernel hook support built in", "", errors.New("the kernel was built without CONFIG_BPF_LSM=y"))
	} else {
		r.add("kernel hook support built in", "yes", nil)
	}

	r.add(checkLSMActive())

	if kernelHasRingbuf(kernel) {
		r.add("kernel event ring buffer", "Linux "+minKernel+" or newer", nil)
	} else {
		r.add("kernel event ring buffer", "", fmt.Errorf("the kernel is too old: fsprotect needs Linux %s or newer", minKernel))
	}

	if kernelHasBPFLoop(kernel) {
		r.add("folder walk", "full-depth loop (Linux 5.17+, 256 levels)", nil)
	} else {
		r.add("folder walk", "bounded loop fallback (Linux 5.8-5.16, 48 levels)", nil)
	}

	r.add(checkLockdown())

	args, layouts, err := locateHookArgs(spec, func(p *ebpf.ProgramSpec) ([]btf.FuncParam, error) {
		return hookParams(kernel, p)
	})
	r.args, r.layouts = args, layouts
	if err != nil {
		r.add("hooks", "", err)
	} else {
		r.add("hooks", fmt.Sprintf("all %d found, arguments located", len(spec.Programs)), nil)
		for name, fn := range btfIDConsts {
			var f *btf.Func
			if kernel.TypeByName(fn, &f) == nil {
				if id, err := kernel.TypeID(f); err == nil {
					r.args[name] = uint32(id)
				}
			}
		}
	}
	return r
}

func checkLSMActive() (string, string, error) {
	const what = "kernel hook support active"
	data, err := os.ReadFile(lsmFile)
	if err != nil {
		return what, "", fmt.Errorf("can't read %s: %v", lsmFile, err)
	}
	list := strings.TrimSpace(string(data))
	for _, l := range strings.Split(list, ",") {
		if l == "bpf" {
			return what, "yes", nil
		}
	}
	// The fix needs the kernel's own names, so only a failure shows them.
	return what, "", fmt.Errorf(`not switched on. Add  lsm=%s,bpf  to GRUB_CMDLINE_LINUX in /etc/default/grub, then run sudo update-grub and reboot`, list)
}

func checkLockdown() (string, string, error) {
	const what = "kernel lockdown"
	data, err := os.ReadFile(lockdownFile)
	if errors.Is(err, os.ErrNotExist) {
		return what, "not built in", nil
	}
	if err != nil {
		return what, "", fmt.Errorf("can't read %s: %v", lockdownFile, err)
	}
	mode := strings.TrimSpace(string(data))
	if strings.Contains(mode, "[confidentiality]") {
		return what, "", errors.New("lockdown is in confidentiality mode, which stops kernel hooks from reading kernel memory; boot with lockdown=integrity (or without lockdown)")
	}
	cur := mode
	if i, j := strings.Index(mode, "["), strings.Index(mode, "]"); i >= 0 && j > i {
		cur = mode[i+1 : j]
	}
	return what, cur, nil
}

// printKernelReport shows r the way `fsprotect check` does.
func printKernelReport(r *kernelReport, verbose bool) {
	fmt.Printf("Kernel %s (%s)\n", r.release, r.machine)
	for _, c := range r.checks {
		if c.err != nil {
			fmt.Printf("  FAIL  %s: %v\n", c.what, c.err)
		} else {
			fmt.Printf("  ok    %s: %s\n", c.what, c.info)
		}
	}
	if verbose {
		fmt.Println("Hook arguments on this kernel:")
		for _, l := range r.layouts {
			fmt.Println("        " + l)
		}
	}
	if r.err() != nil {
		fmt.Println("fsprotect can't run on this kernel.")
	} else {
		fmt.Println("fsprotect can run on this kernel.")
	}
}

// cmdCheck reports whether this kernel can run fsprotect.
func cmdCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	verbose := fs.Bool("v", false, "also show each hook's arguments on this kernel")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: fsprotect check [-v]")
		fmt.Fprintln(fs.Output(), "Checks that this kernel can run fsprotect. Needs no root and changes nothing.")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	_, r, _, err := selectKernelSpec()
	if err != nil {
		return err
	}
	printKernelReport(r, *verbose)
	if r.err() != nil {
		os.Exit(1)
	}
	return nil
}
