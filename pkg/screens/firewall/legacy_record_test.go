package firewall_test

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The record of origin/main's Firewall path (refactor plan slice 4, unit
// (d), next/s4-replace; _internal/docs/engineering/engine/parity-firewall.md §8): the goldens
// pkg/characterization recorded of it, frozen under legacyDir before the
// code they ran was deleted, each at the path it had under
// pkg/characterization/testdata/golden, its bytes as at 93cea813 (git show
// 93cea813:pkg/characterization/testdata/golden/<path> equals it, but
// for the example SSH port, 2020 here since next/port-2020 (the
// maintainer, 2026-11-17)). Nothing
// regenerates them: the tests that wrote them are retired (but
// TestOperationGoldens, which still writes its own
// ops/configure_secure_firewall, copied here), and this package's -update
// writes testdata/golden/parity.golden and parity-firewall.md's region
// alone.

// legacyRecord is each frozen file, by its path under legacyDir, with its
// SHA-256; read is the TestParity scenarios that read it, comma-separated,
// or "not a row" for one TestParityGoldens names as not a row, with why
// (notRows).
var legacyRecord = []struct{ path, sum, read string }{
	{"menu/firewall_configure_dry_run.golden", "031a0804c262da4d465e8c070ea3e19a19aa56a584658dc6750f20a697a122f3", "dry-configure"},
	{"menu/firewall_invalid_key.golden", "c760aa6138a8d5570a77bafd91e09b267609f2a4722c78a9ee4ed5d19ebe9e38", "not a row"},
	{"menu/firewall_item1_active_no.golden", "81681cfc1df6cf2409d4e5504e29d7ea02d75e90c36a9024e09c100fe58f4a32", "disable-no"},
	{"menu/firewall_item1_active_yes_dry_run.golden", "5d245688e217f60faeb925635dd70b354e24038093bfff161ded6c18bb630ed7", "dry-disable"},
	{"menu/firewall_item1_active_yes_stub.golden", "f30d694f2b127939111df6af34543b7775a0863e5feb8322cfc0ef217484880a", "disable"},
	{"menu/firewall_item1_inactive_dry_run.golden", "d5d475b8373490cb4868f9234c1514d7bcd1d4f3a1c9161f93c13debc61ddc2d", "dry-enable"},
	{"menu/firewall_item1_inactive_enable_runs_configure.golden", "769351f9774f82c9a9638f0270008727f71f107d1dceeb31229d45e032d2eca8", "enable"},
	{"menu/firewall_item1_not_installed_dry_run.golden", "516ba56bddbcfbe6b1d3576cd9f325f5cc8aecfc2850b165ec919b5c38e75c02", "dry-install"},
	{"menu/firewall_item1_not_installed_stub.golden", "ef61162b514957c977ec2fc8d7a96f3124ad604eba3def60cd50898f1087a334", "install, install-stock"},
	{"menu/firewall_item2_active_rules_are_reset.golden", "4c6d11b79361011f8d6e96f70184683ddcc495c94204aeec9d11f554e0576abe", "active-rules"},
	{"menu/firewall_item2_allows_configured_port_not_sshds.golden", "66dafce465f1735a53d7f853329c00abaa2fc1a02788c364afa6169ec4c4d57d", "configure"},
	{"menu/firewall_item2_fails_part_way.golden", "d56a4f7ead3f199522fd8848a07caf0fac1cffafe9941e4fb84adf4b67d077cf", "fails"},
	{"menu/firewall_item2_not_installed_hidden_still_runs.golden", "b74c3d25ab8c94e6fce5ab15b4b7f9e3811a00f0bd09199a7f961b8c8afa0215", "no-ufw-item2"},
	{"menu/firewall_item2_profiles.golden", "773dd3b9699b8c63bccfb9e668677200cde540ec13c2dcf2351366ef793578a2", "profiles"},
	{"menu/firewall_open_active_no_rule.golden", "5309ee32ce8ba08b677d02eab31c5f6c93215b52fa13731393a1b2794d128e61", "not a row"},
	{"menu/firewall_open_active_rule_listed_by_its_comment.golden", "0647ed62f456d0c4edf02dd31fdc1f685f44b9aab4208a4c0765125ec97c67e6", "not a row"},
	{"menu/firewall_open_active_rules_listed_if_status_is_verbose.golden", "59484045b4547d34be890d9493262ba5540b3c3f37aa34c12df0d51aecf41e5a", "not a row"},
	{"menu/firewall_open_active_rules_never_listed.golden", "9d3dc290dd5665ac270301dcc8077db3926792ed5fed020238623aef7fa4380d", "not a row"},
	{"menu/firewall_open_inactive.golden", "ab137e0835aa99c1932a2bf7e602aec4892c7396fe4fc5f98d553950cb8a6b76", "not a row"},
	{"menu/firewall_open_not_installed.golden", "7f8acc3fbb41d1d22130c1bde62ffc31ff368924dc14d312e4a5f135a49eef1c", "not a row"},
	{"menu/firewall_open_port_2020_while_sshd_says_22.golden", "77ec49134e6df66e6a88d9c18611fd770c6245aee1b48260adcbd5a9651dd9fb", "not a row"},
	{"menu/firewall_open_port_22_warns.golden", "c97bdee11d5a6e3e18aadb078b0a6687580d61c1e9b7f271c4cf3297c27259d8", "not a row"},
	{"menu/firewall_open_profiles.golden", "275d2cc9b7e010a977b6cd1a514378ed8cc8f108a20b406aff778e84b9c8f3bd", "not a row"},
	{"menu/firewall_open_status_fails_reads_inactive.golden", "0022491df1b4e0be1475cfb2369526878b2f6d618011f3a8a09f975bd966d801", "not a row"},
	{"menu/firewall_profiles_add.golden", "84521546ae9ab03a67b304047c56ee8a22db2824c7bbc89183045db183d2a7d8", "add"},
	{"menu/firewall_profiles_add_bad_port_after_all_answers.golden", "862ac822eeb07bb90ede909b39d4763b0eb4918589895470355a79dc63086474", "add-bad-port"},
	{"menu/firewall_profiles_add_duplicate_name.golden", "a338e8e43a1e15f65f0f827f6f15896bbeca3e2ac955683853e612695c3d8527", "add-case"},
	{"menu/firewall_profiles_add_empty_name.golden", "6f6f6de8fa7042b7598711aac8ac64b887610aebca9559d7ffd8370ff5eec500", "add-no-name"},
	{"menu/firewall_profiles_add_empty_ports.golden", "45d6b38ac10a772130a2458c846343d40bd15449e7047da21c852654fd8c3419", "add-no-ports"},
	{"menu/firewall_profiles_add_plan_only_refused.golden", "99f6c673479bd1cb4292daf0845dde5265299ee7532850402daf5ab01f58f850", "dry-add"},
	{"menu/firewall_profiles_add_port_check_is_a_slash.golden", "894e1edff20fde9dc72512c58a24de4c9987f4884a36109a1b7642f94a7015fc", "add-slash"},
	{"menu/firewall_profiles_apply_dry_run.golden", "90e40e9dc14b68990003e25b6046d1b77875c2ba700b7aaa8e3e102f01a59abe", "dry-apply"},
	{"menu/firewall_profiles_apply_stub.golden", "d21338fe10633c51ba1a3141a48bcbe78123306031bc931db4983469a3e385e3", "apply"},
	{"menu/firewall_profiles_hidden_items_none_to_act_on.golden", "6f9299118607ffa19186f58373b1f44e27724e1497cbc8aff91deefaf21a4420", "not a row"},
	{"menu/firewall_profiles_invalid.golden", "267661e9489d4f364ec066142b59ca0d6783706362f596166ec27aa79b61c964", "not a row"},
	{"menu/firewall_profiles_none.golden", "0e2ee9c043d88aeaf27557a38875378680f53b5c4a50a54f0eb3496b556d344d", "not a row"},
	{"menu/firewall_profiles_not_installed_hidden_still_runs.golden", "1c373dc10265f3b622e1a7e754fbd2cc46b42cf2781f3fbb9390a6eda1b136f6", "not a row"},
	{"menu/firewall_profiles_quit_q.golden", "d80d5a60b3d997cb9e0cf307269447c383143ed067ea5eb1cd72daee84fdc5f0", "not a row"},
	{"menu/firewall_profiles_remove_bad_number.golden", "1fdfb3a4feab705791a79cd3b4eec5e9113f7798e955f3b8b7665643a46f4f54", "not a row"},
	{"menu/firewall_profiles_remove_no.golden", "8a0621ee5c7f700c3fd51360e9ecdb1b28ca377f5859631478ed767cfcc7b884", "remove-no"},
	{"menu/firewall_profiles_remove_plan_only_refused.golden", "51e9ae4311bf74496fe13a5df58f95eaca359f532fb624d204d6373f2e33da1c", "dry-remove"},
	{"menu/firewall_profiles_remove_yes.golden", "8921a4c3aaff63d867faa3d0d4b63474c6628d7eee12dbe992dd6918ed32f89c", "remove"},
	{"menu/firewall_profiles_two.golden", "66a01fb109232583411c0e03a6c2577484e6b444dd6d35cfd6fcc50b5851f794", "not a row"},
	{"menu/firewall_proxmox_active_disable_stub.golden", "4919bb30ecf0b08694fa322cb7a0be75f51c1754fa612f92d5775a479d1fad20", "pve-active"},
	{"menu/firewall_proxmox_item1_refused.golden", "048c1f2f1a25a337388f84acb5c02c27913de6dc5e9a5e5db24f5f8587f1b18b", "pve-item1"},
	{"menu/firewall_proxmox_item2_refused.golden", "db60a8c68882645b0e154aeb453dec9aeaec92e5d6be18f46223be20915c7712", "pve-item2"},
	{"menu/firewall_proxmox_open_says_nothing.golden", "4175967f3cae4f845abbc7f873e8d239e58c0d2fdeabbad836617e07dc5b6369", "pve-open"},
	{"menu/firewall_quit_q.golden", "6cb9e240f6517f612929260ac96d2bdaec17ea2e2e6b92bde1da59c2fac6e10a", "not a row"},
	{"menu/firewall_return_0.golden", "aed30476990f73455e7eb08b839999f50502cf41c0cf117cf3f173bc33e1611c", "not a row"},
	{"ops/configure_secure_firewall/alpine.golden", "e84e00ecfb16b8e1bc93d89d077670eac9d3b93d1f71423e14806f5164a649c5", "w, w-stock"},
	{"ops/configure_secure_firewall/debian.golden", "2afd51c1a0d4685ad73414e7d79ad8c3aedea67af2ab2df4aa7bf223929f53fe", "w"},
	{"ops/configure_secure_firewall/proxmox.golden", "5cc280fec3425badea99f4d0592225adf3c649fe38e68f3023781429112c6b85", "w"},
	{"ops/configure_secure_firewall/ubuntu.golden", "30fa1c656ac336b669815dff8ebbb384461589978a13e4bab116fadb50ddf3b9", "w"},
	{"ops/configure_secure_firewall_profiles/alpine.golden", "84de6c10394eb15f1072fe22f6dc0f48eee3427737725e14bc8cd94897150447", "item2-profile"},
	{"ops/configure_secure_firewall_profiles/debian.golden", "ef2788a61102d3b0b35057a98b182a70a5f171c03ed077fa0e7c7471d04ed8ca", "item2-profile"},
	{"ops/configure_secure_firewall_profiles/proxmox.golden", "86e429c26a624e22040fa03039d7390943fdf85e4ac684fadd278a9d49d46468", "item2-profile"},
	{"ops/configure_secure_firewall_profiles/ubuntu.golden", "50ce6b6ea09bbe968ce0d94ef7ff114ba248939f11e496f543c55e06c515f9dc", "item2-profile"},
}

// TestLegacyRecord holds the record: every file listed is under
// legacyDir with the bytes it was frozen with (its SHA-256), no other
// file is there, the scenarios reading each file, on the distributions
// they run on, are the ones listed, and each listed as not a row is a
// not-row.
func TestLegacyRecord(t *testing.T) {
	var found []string
	err := filepath.WalkDir(legacyDir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(legacyDir, path)
			found = append(found, filepath.ToSlash(rel))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var listed []string
	reads := map[string]string{}
	for _, f := range legacyRecord {
		listed = append(listed, f.path)
		reads[f.path] = f.read
		data, err := os.ReadFile(filepath.Join(legacyDir, filepath.FromSlash(f.path)))
		if err != nil {
			t.Errorf("%s: %v", f.path, err)
			continue
		}
		if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != f.sum {
			t.Errorf("%s is not as frozen at 93cea813: SHA-256 %x, want %s", f.path, sum, f.sum)
		}
		if f.read == "not a row" && notRows[f.path] == "" {
			t.Errorf("%s is listed as not a row, but notRows does not name it", f.path)
		}
	}
	slices.Sort(found)
	slices.Sort(listed)
	if !slices.Equal(found, listed) {
		t.Errorf("%s holds %q, want the record's %q", legacyDir, found, listed)
	}
	readBy := map[string][]string{}
	for _, sc := range scenarios {
		for _, d := range distros {
			if len(sc.Only) > 0 && !slices.Contains(sc.Only, d.Name) {
				continue
			}
			g := strings.ReplaceAll(sc.Golden, "{d}", d.Name)
			if !slices.Contains(readBy[g], sc.Name) {
				readBy[g] = append(readBy[g], sc.Name)
			}
		}
	}
	for g, names := range readBy {
		if got := strings.Join(names, ", "); reads[g] != got {
			t.Errorf("%s is read by %q, which the record lists as %q", g, got, reads[g])
		}
	}
	for g, r := range reads {
		if r != "not a row" && readBy[g] == nil {
			t.Errorf("%s is listed as read by %q, but no scenario reads it", g, r)
		}
	}
}
