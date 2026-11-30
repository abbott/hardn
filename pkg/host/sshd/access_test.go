package sshd

import (
	"slices"
	"strings"
	"testing"
)

// TestReadAccess: where the files set AllowUsers, DenyUsers, AllowGroups
// and DenyGroups, read from the files themselves
// (_internal/docs/engineering/engine/design-allowed-users.md, R2): hardn's own global lines
// apart, every other line is Elsewhere, a Match block's among them, Match
// Group too, which no sshd -T -C probe reads.
func TestReadAccess(t *testing.T) {
	main := IncludeLine + "\n\nUsePAM yes\n"
	lines := func(a Access) string {
		var out []string
		for _, l := range a.Elsewhere {
			s := l.Keyword + " " + strings.Join(l.Args, " ") + " @" + strings.TrimPrefix(l.File, DropInDir+"/")
			if l.Match != nil {
				s += " [" + l.Match.Text + "]"
			}
			out = append(out, s)
		}
		return strings.Join(out, "; ")
	}
	for _, tc := range []struct {
		name      string
		main      string
		drops     []File
		own, deny []string
		elsewhere string
	}{
		{name: "nothing set", main: main},
		{name: "hardn's own line, in any case, each entry once", main: main,
			drops: []File{{Path: HardnDropIn, Data: []byte("# Set by hardn:\nAllowUsers george alice\nallowusers=alice bob\nPermitRootLogin no\n")}},
			own:   []string{"george", "alice", "bob"}},
		{name: "hardn's own DenyUsers and group lists", main: main,
			drops: []File{{Path: HardnDropIn, Data: []byte("AllowUsers george\nDenyUsers bob eve@198.51.100.7\nAllowGroups ssh-users\nDenyGroups nossh\n")}},
			own:   []string{"george"}, deny: []string{"bob", "eve@198.51.100.7"},
			elsewhere: "allowgroups ssh-users @00-hardn.conf; denygroups nossh @00-hardn.conf"},
		{name: "another drop-in and sshd_config", main: main + "DenyUsers bob\n",
			drops:     []File{{Path: HardnDropIn, Data: []byte("AllowUsers george\n")}, {Path: DropInDir + "/10-allow.conf", Data: []byte("AllowUsers deploy\n")}},
			own:       []string{"george"},
			elsewhere: "allowusers deploy @10-allow.conf; denyusers bob @" + MainConfig},
		{name: "a Match Group block in a drop-in", main: main,
			drops:     []File{{Path: DropInDir + "/20-site.conf", Data: []byte("Match Group staff\n    AllowUsers george\n")}},
			elsewhere: "allowusers george @20-site.conf [Match Group staff]"},
		{name: "a Match block in sshd_config, equal to the global list", main: main + "Match Address 192.0.2.0/24\n  AllowUsers george\n",
			drops:     []File{{Path: HardnDropIn, Data: []byte("AllowUsers george\n")}},
			own:       []string{"george"},
			elsewhere: "allowusers george @" + MainConfig + " [Match Address 192.0.2.0/24]"},
		{name: "a drop-in not read: no .conf", main: main, drops: []File{{Path: DropInDir + "/10-allow.conf.bak", Data: []byte("AllowUsers deploy\n")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := ReadAccess([]byte(tc.main), tc.drops)
			if !slices.Equal(a.Own, tc.own) || !slices.Equal(a.OwnDeny, tc.deny) || lines(a) != tc.elsewhere {
				t.Errorf("own %q, deny %q, elsewhere %q; want %q, %q, %q", a.Own, a.OwnDeny, lines(a), tc.own, tc.deny, tc.elsewhere)
			}
		})
	}
	for k, want := range map[string]string{"allowusers": "AllowUsers", "DENYGROUPS": "DenyGroups", "port": "port"} {
		if got := AccessWord(k); got != want {
			t.Errorf("AccessWord(%q) = %q, want %q", k, got, want)
		}
	}
}

// TestOtherIncludes: every Include line but the stock one in sshd_config
// names files hardn does not read.
func TestOtherIncludes(t *testing.T) {
	stock := IncludeLine + "\n\nUsePAM yes\n"
	for _, tc := range []struct {
		name  string
		main  string
		drops []File
		want  []string
	}{
		{"the stock line alone", stock, []File{{Path: HardnDropIn, Data: []byte("PermitRootLogin no\n")}}, nil},
		{"no Include at all", "UsePAM yes\n", nil, nil},
		{"another in sshd_config", stock + "  include /etc/ssh/extra/*.conf\n", nil, []string{MainConfig + ":4 include /etc/ssh/extra/*.conf"}},
		{"the = form, in a drop-in", stock, []File{{Path: DropInDir + "/10-more.conf", Data: []byte("# more\nInclude=/etc/ssh/more.conf\n")}},
			[]string{DropInDir + "/10-more.conf:2 Include=/etc/ssh/more.conf"}},
		{"the stock line in a drop-in is another Include", stock, []File{{Path: DropInDir + "/10-more.conf", Data: []byte(IncludeLine + "\n")}},
			[]string{DropInDir + "/10-more.conf:1 " + IncludeLine}},
		{"a comment and a file sshd does not read", stock + "# Include /etc/ssh/x.conf\n", []File{{Path: DropInDir + "/x.conf.bak", Data: []byte("Include /a\n")}}, nil},
	} {
		var got []string
		for _, o := range OtherIncludes([]byte(tc.main), tc.drops) {
			got = append(got, o.File+":"+strings.TrimSpace(strings.Join([]string{string(rune('0' + o.Line)), o.Text}, " ")))
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
