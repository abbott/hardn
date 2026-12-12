package accounts

// SetArch makes ReadLastLogins read wtmp in arch's layout for the test's
// length, so both layouts run on any GOARCH. Tests that call it do not run in
// parallel.
func SetArch(t interface{ Cleanup(func()) }, arch string) {
	old := goarch
	goarch = arch
	t.Cleanup(func() { goarch = old })
}
