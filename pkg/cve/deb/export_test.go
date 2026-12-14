package deb

// SetMaxStatus lowers the largest status file ReadStatus reads, until the
// returned func restores it.
func SetMaxStatus(n int64) (restore func()) {
	old := maxStatus
	maxStatus = n
	return func() { maxStatus = old }
}
