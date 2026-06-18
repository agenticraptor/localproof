//go:build linux

package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/agenticraptor/localproof/internal/proxy"
	"github.com/agenticraptor/localproof/internal/receipt"
)

// sandboxedCommand is the hidden argv[1] used when localproof re-executes itself
// inside a fresh network namespace.
const sandboxedCommand = "__sandboxed"

// frame is one line of the NDJSON control stream from the sandboxed child to
// the parent over file descriptor 3.
type frame struct {
	Fatal string         `json:"fatal,omitempty"`
	Event *receipt.Event `json:"event,omitempty"`
}

// runIsolated re-executes localproof inside a new user + network namespace. The
// child brings up loopback, runs the capture proxy and the target program with
// no route to the outside world, and streams events back over fd 3.
func runIsolated(ctx context.Context, opts Options, start time.Time) (Result, error) {
	pr, pw, err := os.Pipe()
	if err != nil {
		return Result{}, fmt.Errorf("create control pipe: %w", err)
	}

	self, err := os.Executable()
	if err != nil {
		self = "/proc/self/exe"
	}

	args := []string{sandboxedCommand}
	if opts.Policy.Block {
		args = append(args, "--block")
	}
	for _, a := range opts.Policy.Allow {
		args = append(args, "--allow", a)
	}
	args = append(args, "--")
	args = append(args, opts.Command...)

	cmd := exec.CommandContext(ctx, self, args...)
	cmd.Stdin = stdinOr(opts.Stdin)
	cmd.Stdout = stdoutOr(opts.Stdout)
	cmd.Stderr = stderrOr(opts.Stderr)
	cmd.ExtraFiles = []*os.File{pw} // becomes fd 3 in the child
	cmd.Env = append(baseEnv(opts.BaseEnv),
		"LOCALPROOF_START="+strconv.FormatInt(start.UnixNano(), 10))
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWNET | syscall.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
	}

	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return Result{}, fmt.Errorf("start isolated process (network-namespace isolation may be disabled; try without --isolate or with sudo): %w", err)
	}
	_ = pw.Close() // parent keeps only the read end

	var (
		mu       sync.Mutex
		events   []receipt.Event
		fatalMsg string
		readDone = make(chan struct{})
	)
	go func() {
		defer close(readDone)
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for sc.Scan() {
			var f frame
			if err := json.Unmarshal(sc.Bytes(), &f); err != nil {
				continue
			}
			switch {
			case f.Fatal != "":
				mu.Lock()
				fatalMsg = f.Fatal
				mu.Unlock()
			case f.Event != nil:
				mu.Lock()
				events = append(events, *f.Event)
				mu.Unlock()
				if opts.OnEvent != nil {
					opts.OnEvent(*f.Event)
				}
			}
		}
	}()

	exitCode, runErr := waitCmd(cmd)
	<-readDone
	_ = pr.Close()

	if runErr != nil {
		return Result{}, runErr
	}
	mu.Lock()
	defer mu.Unlock()
	if fatalMsg != "" {
		return Result{}, fmt.Errorf("isolated run failed: %s", fatalMsg)
	}

	return Result{
		Events:      events,
		ExitCode:    exitCode,
		Enforcement: receipt.EnforcementNetns,
		Started:     start,
		Finished:    time.Now(),
	}, nil
}

// IsSandboxedChild reports whether argv indicates the hidden re-exec.
func IsSandboxedChild(args []string) bool {
	return len(args) > 1 && args[1] == sandboxedCommand
}

// RunSandboxedChild is the entry point for the re-executed process. It runs
// inside the new namespaces, brings up loopback, and runs the proxy + target,
// streaming events to fd 3. It never returns; it exits with the target's code.
func RunSandboxedChild(args []string) {
	out := os.NewFile(3, "control")
	// Ensure the control pipe is not inherited by the wrapped program, so it
	// cannot inject or suppress events on the channel the parent trusts.
	if out != nil {
		syscall.CloseOnExec(int(out.Fd()))
	}
	fail := func(format string, a ...any) {
		msg := fmt.Sprintf(format, a...)
		if out != nil {
			b, _ := json.Marshal(frame{Fatal: msg})
			_, _ = out.Write(append(b, '\n'))
			_ = out.Close()
		}
		fmt.Fprintln(os.Stderr, "localproof:", msg)
		os.Exit(126)
	}

	policy, command, err := parseSandboxedArgs(args)
	if err != nil {
		fail("%v", err)
	}
	if err := bringUpLoopback(); err != nil {
		fail("bring up loopback in namespace: %v", err)
	}

	start := time.Now()
	if v := os.Getenv("LOCALPROOF_START"); v != "" {
		if ns, err := strconv.ParseInt(v, 10, 64); err == nil {
			start = time.Unix(0, ns)
		}
	}

	var writeMu sync.Mutex
	enc := json.NewEncoder(out)
	onEvent := func(e receipt.Event) {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = enc.Encode(frame{Event: &e})
	}

	res, err := runProxy(context.Background(), Options{
		Command: command,
		Policy:  policy,
		OnEvent: onEvent,
	}, start)
	if err != nil {
		fail("%v", err)
	}
	_ = out.Close()
	os.Exit(res.ExitCode)
}

// parseSandboxedArgs reads the hidden child argv: __sandboxed [--block]
// [--allow host]... -- cmd args...
func parseSandboxedArgs(args []string) (proxy.Policy, []string, error) {
	var policy proxy.Policy
	i := 2 // skip program name and __sandboxed
	for ; i < len(args); i++ {
		switch args[i] {
		case "--block":
			policy.Block = true
		case "--allow":
			if i+1 >= len(args) {
				return policy, nil, fmt.Errorf("--allow needs a value")
			}
			i++
			policy.Allow = append(policy.Allow, args[i])
		case "--":
			return policy, args[i+1:], nil
		default:
			return policy, nil, fmt.Errorf("unexpected sandbox argument %q", args[i])
		}
	}
	return policy, nil, fmt.Errorf("missing command after --")
}

// bringUpLoopback sets the loopback interface UP inside the current network
// namespace so the in-namespace proxy can bind 127.0.0.1.
func bringUpLoopback() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()

	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return fmt.Errorf("get lo flags: %w", err)
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP | unix.IFF_RUNNING)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
		return fmt.Errorf("set lo up: %w", err)
	}
	return nil
}

// isolateAvailable reports whether Linux network-namespace isolation actually
// works for the current user. Rather than guessing from sysctls (which miss
// AppArmor/LSM restrictions, e.g. Ubuntu 24.04's userns clamp), it performs a
// real probe: it tries to spawn a tiny child inside fresh user + network
// namespaces. If the clone succeeds the child exits 0; if the kernel/LSM blocks
// it, the start fails and we report unavailable.
func isolateAvailable() (bool, string) {
	if os.Geteuid() == 0 {
		return true, "running as root; namespaces available"
	}

	self, err := os.Executable()
	if err != nil || self == "" {
		self = "/proc/self/exe"
	}
	cmd := exec.Command(self, "__nsprobe")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWNET | syscall.CLONE_NEWUSER,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
	}
	if err := cmd.Run(); err != nil {
		return false, "unprivileged user + network namespaces unavailable (run with sudo, or omit --isolate): " + err.Error()
	}
	return true, "verified: user + network namespaces work"
}
