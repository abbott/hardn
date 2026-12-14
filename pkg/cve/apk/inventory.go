package apk

import (
	"context"
	"fmt"
	"strings"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/alpine"
	"github.com/abbott/hardn/pkg/host/detect"
)

// MaxInstalled is the largest installed database read. The Alpine 3.23 VM's
// was 387 KiB for 223 packages, most of it the file lists.
const MaxInstalled = 64 << 20

// Installed is one installed package as apk's installed database records
// it: Name ("P:"), Version ("V:") and Origin ("o:"), the source package
// secdb is keyed by; "" where the record has no "o:".
type Installed struct {
	Name, Version, Origin string
}

// ParseInventory parses alpine.InstalledDB's content, keeping each record's
// name, version and origin (alpine.ParseInstalled keeps the first two
// only). Every line must be "<letter>:<value>", as apk-tools 3.0 writes it
// on Alpine 3.23 and 3.24 (testdata/README). A record with no P: or no V:,
// or with P:, V: or o: twice, a name in two records, or any other line is an
// error naming the line: the inventory is then not established.
func ParseInventory(data []byte) ([]Installed, error) {
	var out []Installed
	seen := map[string]bool{}
	var cur Installed
	var have [3]bool // P, V, o
	start := 0       // the record's first line, from 1; 0: no record open
	end := func() error {
		switch {
		case start == 0:
		case !have[0] || !have[1] || cur.Name == "" || cur.Version == "":
			return fmt.Errorf("apk: %s: the record at line %d has no P: or no V:: %w", alpine.InstalledDB, start, detect.ErrUnrecognised)
		case seen[cur.Name]:
			return fmt.Errorf("apk: %s: the record at line %d: %s twice: %w", alpine.InstalledDB, start, cur.Name, detect.ErrUnrecognised)
		default:
			seen[cur.Name] = true
			out = append(out, cur)
		}
		cur, have, start = Installed{}, [3]bool{}, 0
		return nil
	}
	set := func(i int, dst *string, v string) bool {
		if have[i] {
			return false
		}
		have[i], *dst = true, v
		return true
	}
	for i, l := range strings.Split(string(data), "\n") {
		if l == "" {
			if err := end(); err != nil {
				return nil, err
			}
			continue
		}
		if start == 0 {
			start = i + 1
		}
		if len(l) < 2 || l[1] != ':' || !letter(l[0]) {
			return nil, fmt.Errorf("apk: %s: line %d is not <letter>:<value>: %w", alpine.InstalledDB, i+1, detect.ErrUnrecognised)
		}
		ok := true
		switch l[0] {
		case 'P':
			ok = set(0, &cur.Name, l[2:])
		case 'V':
			ok = set(1, &cur.Version, l[2:])
		case 'o':
			ok = set(2, &cur.Origin, l[2:])
		}
		if !ok {
			return nil, fmt.Errorf("apk: %s: line %d: %c: twice in a record: %w", alpine.InstalledDB, i+1, l[0], detect.ErrUnrecognised)
		}
	}
	if err := end(); err != nil {
		return nil, err
	}
	return out, nil
}

func letter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// ReadInventory reads and parses alpine.InstalledDB, refusing one over
// MaxInstalled. It changes nothing.
func ReadInventory(ctx context.Context, sys host.System) ([]Installed, error) {
	fi, err := sys.Stat(ctx, alpine.InstalledDB)
	if err != nil {
		return nil, fmt.Errorf("apk: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > MaxInstalled {
		return nil, fmt.Errorf("apk: %s: not a regular file of at most %d bytes: %w", alpine.InstalledDB, MaxInstalled, detect.ErrUnrecognised)
	}
	data, err := sys.ReadFile(ctx, alpine.InstalledDB)
	if err != nil {
		return nil, fmt.Errorf("apk: %w", err)
	}
	if len(data) > MaxInstalled {
		return nil, fmt.Errorf("apk: %s: over %d bytes: %w", alpine.InstalledDB, MaxInstalled, detect.ErrUnrecognised)
	}
	return ParseInventory(data)
}
