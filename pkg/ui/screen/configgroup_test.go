package screen

import (
	"strconv"
	"strings"
	"testing"
)

// TestConfigGroup: the Configuration group is its title bar, the five items in
// order with their words, Return and "Option", with no heading, status or section;
// 11 lines at every height, the prompt last; and Screen draws what Render renders.
// Without DNS it has four items, NTP Settings 2, Syslog Settings 3 and Changed
// Files 4. The keys are unique, from 1, with DNS and without.
func TestConfigGroup(t *testing.T) {
	group := ConfigGroup{DNS: true}
	sub := group.SubMenu()
	if sub.Title.Title != "Configuration" || len(sub.Title.Parents) != 0 || sub.Heading != "" || len(sub.Sections) != 0 ||
		len(sub.Status.Rows) != 0 || sub.Alert != nil || sub.Menu.Exit.Label != "Return" || sub.Prompt != "Option" {
		t.Errorf("the group: %+v", sub)
	}
	const want = `# Configuration ################################################

   1) hardn.yml            View or edit the file hardn reads
   2) DNS Settings         Configure nameservers
   3) NTP Settings         Keep the clock in sync
   4) Syslog Settings      Send logs to a syslog server
   5) Changed Files        Files hardn created or edited

   0) Return

    > Option [0-5 or q]:`
	for _, h := range []int{24, 40} {
		out := strings.Join(drawn(sub.Render(plainAt(h, false))), "\n")
		if strings.TrimRight(out, " ") != want || lines(out) != 11 {
			t.Errorf("at %d rows, %d lines:\n%s\nwant:\n%s", h, lines(out), out, want)
		}
	}
	for i, key := range []string{ConfigFileItem, ConfigDNSItem, ConfigTimeSyncItem, ConfigLogForwardItem, ConfigChangedItem} {
		if sub.Menu.Items[i].Key != key || group.Key(key) != key {
			t.Errorf("item %d has the key %q (Key %q), want %q", i+1, sub.Menu.Items[i].Key, group.Key(key), key)
		}
	}

	const noDNS = `# Configuration ################################################

   1) hardn.yml            View or edit the file hardn reads
   2) NTP Settings         Keep the clock in sync
   3) Syslog Settings      Send logs to a syslog server
   4) Changed Files        Files hardn created or edited

   0) Return

    > Option [0-4 or q]:`
	group = ConfigGroup{}
	if out := strings.Join(drawn(group.SubMenu().Render(plainAt(24, false))), "\n"); strings.TrimRight(out, " ") != noDNS {
		t.Errorf("without DNS:\n%s\nwant:\n%s", out, noDNS)
	}
	if group.Key(ConfigFileItem) != "1" || group.Key(ConfigDNSItem) != "" || group.Key(ConfigTimeSyncItem) != "2" ||
		group.Key(ConfigLogForwardItem) != "3" || group.Key(ConfigChangedItem) != "4" {
		t.Errorf("without DNS, the keys: %q, %q, %q, %q, %q", group.Key(ConfigFileItem), group.Key(ConfigDNSItem), group.Key(ConfigTimeSyncItem),
			group.Key(ConfigLogForwardItem), group.Key(ConfigChangedItem))
	}
	for _, g := range []ConfigGroup{{DNS: true}, {}} {
		seen := map[string]bool{}
		for i, it := range g.SubMenu().Menu.Items {
			if seen[it.Key] || it.Key != strconv.Itoa(i+1) {
				t.Errorf("DNS %v: item %d (%s) has the key %q", g.DNS, i+1, it.Label, it.Key)
			}
			seen[it.Key] = true
		}
		if g.Key("6") != "" || g.Key("") != "" {
			t.Errorf("DNS %v: a key for no item", g.DNS)
		}
	}
}
