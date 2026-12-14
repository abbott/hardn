package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
)

// jails are the jails fail2ban-client status lists, in its order. Its
// output, as root on Debian 13 and Alpine 3.24 (2026-12-14):
//
//	Status
//	|- Number of jail:	2
//	`- Jail list:	sshd, sshd-ddos
//
// Another user gets exit 255 and "Permission denied to socket". A command
// that fails, a missing fail2ban-client, or output with no "Jail list:"
// line is an error: the jails are then not read.
func jails(ctx context.Context, sys host.System) ([]string, error) {
	res, err := sys.Run(ctx, "fail2ban-client", "status")
	if err != nil {
		return nil, fmt.Errorf("tools: fail2ban-client status: %w", err)
	}
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		_, list, ok := strings.Cut(line, "Jail list:")
		if !ok {
			continue
		}
		out := []string{}
		if list = strings.TrimSpace(list); list == "" {
			return out, nil
		}
		for _, j := range strings.Split(list, ", ") {
			if j = strings.TrimSpace(j); j == "" {
				return nil, fmt.Errorf("tools: fail2ban-client status: jail list %q: %w", list, detect.ErrUnrecognised)
			}
			out = append(out, j)
		}
		return out, nil
	}
	return nil, fmt.Errorf("tools: fail2ban-client status: no jail list: %w", detect.ErrUnrecognised)
}

// noRules is what auditctl -l prints where the kernel has no rules
// (Debian 13, Ubuntu 22.04 and 26.04, Rocky 9; 2026-12-14).
const noRules = "No rules"

// rules counts the rules the kernel has loaded: auditctl -l prints one a
// line, or exactly noRules for none. Anything else is an error, the count
// not made: auditctl missing (AlmaLinux 10 ships it in audit-rules, not
// installed by default), failing, or printing nothing on stdout (Alpine
// 3.24, its audit system disabled, says so on stderr and exits 0).
func rules(ctx context.Context, sys host.System) (int, error) {
	res, err := sys.Run(ctx, "auditctl", "-l")
	if err != nil {
		return 0, fmt.Errorf("tools: auditctl -l: %w", err)
	}
	out := strings.TrimSpace(string(res.Stdout))
	if out == noRules {
		return 0, nil
	}
	n := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	if n == 0 {
		return 0, fmt.Errorf("tools: auditctl -l printed nothing: %w", detect.ErrUnrecognised)
	}
	return n, nil
}
