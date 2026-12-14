package header

import "time"

// CompareKernels gives the tests the comparison of kernel releases.
var CompareKernels = compareKernels

// UnknownOf gives the tests the kind of unknown a source's error makes.
var UnknownOf = unknownOf

// SetRestartingWait sets needsRestarting's bound on its wait for hardn's
// own dnf lock, and returns what puts it back.
func SetRestartingWait(d time.Duration) (undo func()) {
	was := restartingWait
	restartingWait = d
	return func() { restartingWait = was }
}

// ForgetRestarting drops needsRestarting's last answer, as at a start.
func ForgetRestarting() {
	lastRestarting.mu.Lock()
	defer lastRestarting.mu.Unlock()
	lastRestarting.src, lastRestarting.ok = source{}, false
}
