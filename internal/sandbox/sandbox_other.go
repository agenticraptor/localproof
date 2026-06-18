//go:build !linux

package sandbox

import (
	"context"
	"runtime"
	"time"
)

// runIsolated is unsupported off Linux; callers should fall back to the proxy.
func runIsolated(_ context.Context, _ Options, _ time.Time) (Result, error) {
	return Result{}, ErrIsolateUnsupported
}

// IsSandboxedChild is always false on non-Linux platforms.
func IsSandboxedChild(_ []string) bool { return false }

// RunSandboxedChild is never invoked on non-Linux platforms.
func RunSandboxedChild(_ []string) {}

// isolateAvailable reports that namespace isolation is unavailable here.
func isolateAvailable() (bool, string) {
	return false, "network-namespace isolation is only available on Linux (current: " + runtime.GOOS + ")"
}
