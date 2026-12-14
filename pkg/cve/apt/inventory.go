package apt

import (
	"context"
	"fmt"

	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/host"
)

// Inventory is what the check walks: dpkg's packages with files on disk.
type Inventory struct {
	// Native is the host's own architecture: dpkg's ("amd64").
	Native string
	// OnDisk is deb.Status.OnDisk: the installed packages, then those
	// half-installed, unpacked, half-configured or awaiting triggers.
	OnDisk []deb.Package
	// Incomplete holds the packages of OnDisk that are not fully
	// installed: a State other than deb.Installed, or deb.Package.ReinstReq
	// set. Each keeps Result.Covered false.
	Incomplete []deb.Package
}

// InventoryOf builds the inventory of a parsed status file. ParseStatus
// has checked that dpkg is installed; its architecture is the native one.
func InventoryOf(st deb.Status) Inventory {
	inv := Inventory{OnDisk: st.OnDisk()}
	for _, p := range st.Installed {
		if p.Name == "dpkg" {
			inv.Native = p.Arch
		}
	}
	for _, p := range inv.OnDisk {
		if p.State != deb.Installed || p.ReinstReq {
			inv.Incomplete = append(inv.Incomplete, p)
		}
	}
	return inv
}

// ReadInventory reads dpkg's status file through sys (deb.ReadStatus) and
// builds its inventory.
func ReadInventory(ctx context.Context, sys host.System) (Inventory, error) {
	st, err := deb.ReadStatus(ctx, sys)
	if err != nil {
		return Inventory{}, fmt.Errorf("apt: %w", err)
	}
	return InventoryOf(st), nil
}

// AptName is p's name as apt-cache takes and prints it: the bare name for
// the native architecture and "all", "name:arch" for another
// (deb.Policy.Name). No recorded host had a foreign-architecture package
// [unverified: apt's printing of one].
func (inv Inventory) AptName(p deb.Package) string {
	if p.Arch == inv.Native || p.Arch == "all" {
		return p.Name
	}
	return p.Name + ":" + p.Arch
}
