package screen

import (
	"strings"
	"testing"
)

// changedRows is a host's list, as the runner fills it (synthetic values).
var changedRows = ChangedFiles{
	Created: []ChangedFile{
		{"User", "/etc/sudoers.d/hardn-grant-george"},
		{"User", "/home/george/.ssh/authorized_keys"},
		{"SSH", "/etc/ssh/sshd_config.d/00-hardn.conf"},
		{"Kernel", "/etc/sysctl.d/90-hardn.conf"},
		{"Auto Updates", "/etc/apt/apt.conf.d/52hardn-auto-upgrades"},
	},
	Edited: []ChangedFile{{"NTP Settings", "/etc/chrony/chrony.conf"}},
}

// TestChangedFiles: the screen's drawings, the same at 24 and 40 rows: the two
// sections, a path with no room beside its name under it; an empty list's one
// line; an unreadable list's warning; a section with no rows left out.
func TestChangedFiles(t *testing.T) {
	for _, tt := range []struct {
		name string
		v    ChangedFiles
		want string
	}{
		{"rows", changedRows, `# Changed Files ################################################

  Created by hardn ---------------------------------------------

   -  User                 /etc/sudoers.d/hardn-grant-george
   -  User                 /home/george/.ssh/authorized_keys
   -  SSH                  /etc/ssh/sshd_config.d/00-hardn.conf
   -  Kernel               /etc/sysctl.d/90-hardn.conf
   -  Auto Updates
      /etc/apt/apt.conf.d/52hardn-auto-upgrades

  Edited by hardn ----------------------------------------------

   -  NTP Settings         /etc/chrony/chrony.conf

   0) Return

    > Option [0 or q]:`},
		{"edited only", ChangedFiles{Edited: changedRows.Edited}, `# Changed Files ################################################

  Edited by hardn ----------------------------------------------

   -  NTP Settings         /etc/chrony/chrony.conf

   0) Return

    > Option [0 or q]:`},
		{"empty", ChangedFiles{}, `# Changed Files ################################################

   -  No files yet

   0) Return

    > Option [0 or q]:`},
		{"unreadable", ChangedFiles{Err: "Can't read /var/lib/hardn/files.json", Created: changedRows.Created}, `# Changed Files ################################################

   -  Can't read /var/lib/hardn/files.json

   0) Return

    > Option [0 or q]:`},
	} {
		for _, h := range []int{24, 40} {
			if out := strings.Join(drawn(tt.v.SubMenu().Render(plainAt(h, false))), "\n"); strings.TrimRight(out, " ") != tt.want {
				t.Errorf("%s at %d rows:\n%s\nwant:\n%s", tt.name, h, out, tt.want)
			}
		}
	}
}

// TestChangedFilesLongPath: a path too wide even under its name keeps its
// end, the ellipsis first: 70 cells at 80 columns.
func TestChangedFilesLongPath(t *testing.T) {
	path := "/etc/" + strings.Repeat("x", 54) + "/hardn.conf"
	if len(path) != 70 {
		t.Fatalf("the path is %d cells", len(path))
	}
	out := drawn(ChangedFiles{Created: []ChangedFile{{"Kernel", path}}}.SubMenu().Render(plainAt(24, false)))
	want := "      ..." + path[len(path)-55:]
	if len(out) < 4 || out[2] != "  Created by hardn ---------------------------------------------" || out[4] != "   -  Kernel" || out[5] != want {
		t.Errorf("drawn:\n%s\nwant line 6:\n%s", strings.Join(out, "\n"), want)
	}
}
