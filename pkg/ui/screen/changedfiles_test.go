package screen

import (
	"strings"
	"testing"

	"github.com/charmbracelet/colorprofile"

	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/term"
)

// changedRows is a host's list, as the runner fills it (synthetic values):
// two paths under one name, and one name in both sections.
var changedRows = ChangedFiles{
	Created: []ChangedFile{
		{"User", []string{"/etc/sudoers.d/hardn-grant-george", "/home/george/.ssh/authorized_keys"}},
		{"SSH", []string{"/etc/ssh/sshd_config.d/00-hardn.conf"}},
		{"Kernel", []string{"/etc/sysctl.d/90-hardn.conf"}},
		{"NTP Settings", []string{"/etc/chrony/sources.d/hardn.sources"}},
	},
	Edited: []ChangedFile{{"NTP Settings", []string{"/etc/chrony/chrony.conf"}}},
}

// TestChangedFiles: the screen's drawings, the same at 24 and 40 rows: the two
// sections, each name once per section, its paths under it; an empty list's
// one line; an unreadable list's warning; a section with no rows left out.
func TestChangedFiles(t *testing.T) {
	for _, tt := range []struct {
		name string
		v    ChangedFiles
		want string
	}{
		{"rows", changedRows, `# Changed Files ################################################

  Created by hardn ---------------------------------------------

   -  User
      /etc/sudoers.d/hardn-grant-george
      /home/george/.ssh/authorized_keys
   -  SSH
      /etc/ssh/sshd_config.d/00-hardn.conf
   -  Kernel
      /etc/sysctl.d/90-hardn.conf
   -  NTP Settings
      /etc/chrony/sources.d/hardn.sources

  Edited by hardn ----------------------------------------------

   -  NTP Settings
      /etc/chrony/chrony.conf

   0) Return

    > Option [0 or q]:`},
		{"edited only", ChangedFiles{Edited: changedRows.Edited}, `# Changed Files ################################################

  Edited by hardn ----------------------------------------------

   -  NTP Settings
      /etc/chrony/chrony.conf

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
			var lines []string
			for _, l := range drawn(tt.v.SubMenu().Render(plainAt(h, false))) {
				lines = append(lines, strings.TrimRight(l, " "))
			}
			if out := strings.Join(lines, "\n"); out != tt.want {
				t.Errorf("%s at %d rows:\n%s\nwant:\n%s", tt.name, h, out, tt.want)
			}
		}
	}
}

// TestChangedFilesLongPath: a path too wide for its line under its name keeps
// its end, the ellipsis first: 70 cells at 80 columns, where the content is
// 64 wide, and at 60; a short path under the same name is whole.
func TestChangedFilesLongPath(t *testing.T) {
	path := "/etc/" + strings.Repeat("x", 54) + "/hardn.conf"
	if len(path) != 70 {
		t.Fatalf("the path is %d cells", len(path))
	}
	v := ChangedFiles{Created: []ChangedFile{{"Kernel", []string{"/etc/a.conf", path}}}}
	for _, tt := range []struct{ w, keep int }{{80, 55}, {60, 51}} {
		w := tt.w
		env := term.Fixed(w, colorprofile.TrueColor, false, true)
		env.Height = 24
		out := drawn(v.SubMenu().Render(component.NewCtx(env)))
		want := []string{"   -  Kernel", "      /etc/a.conf", "      ..." + path[len(path)-tt.keep:]}
		if len(out) < 7 || !strings.HasPrefix(out[2], "  Created by hardn ---") ||
			strings.TrimRight(out[4], " ") != want[0] || strings.TrimRight(out[5], " ") != want[1] || out[6] != want[2] {
			t.Errorf("at %d columns, drawn:\n%s\nwant lines 5 to 7:\n%s", w, strings.Join(out, "\n"), strings.Join(want, "\n"))
		}
	}
}
