package dns

import (
	"context"
	"strings"

	"github.com/abbott/hardn/pkg/host"
)

// ReloadArgv makes a running systemd-resolved read its files again, as
// Apply's reload does; StartArgv does so too, and starts one that stopped,
// as an undo's does.
var (
	ReloadArgv = reloadArgv
	StartArgv  = restartArgv
)

// DropInServers are the servers data, a resolved.conf drop-in, leaves
// systemd-resolved with where nothing after it sets DNS=: ok is false where
// data does not reset the list first, as hardn's own does, so that what
// other files set is added to it.
func DropInServers(data []byte) (servers []string, ok bool) {
	for _, a := range confAssignments(data) {
		switch {
		case a.key != "DNS":
		case a.value == "":
			servers, ok = nil, true
		default:
			servers = append(servers, strings.Fields(a.value)...)
		}
	}
	return servers, ok
}

// Loaded wants systemd-resolved's global nameservers to be servers, in
// order, after a reload: ErrNotEffective otherwise.
func Loaded(ctx context.Context, sys host.System, servers []string) error {
	return loaded(ctx, sys, StepReload, servers, nil, false)
}
