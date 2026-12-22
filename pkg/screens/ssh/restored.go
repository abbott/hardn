package ssh

import (
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/host/sshd"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// Restored are the settings that differ between before and after, sshd's
// settings now and as a backup run's file leaves them, as the SSH screen
// words them, after's values: for the Backup screen's review of a restore.
func Restored(before, after sshd.Effective) []component.KeyValue {
	b, a := sshchange.Reading{Effective: before}, sshchange.Reading{Effective: after}
	var rows []component.KeyValue
	if v := a.RootValue(); v != b.RootValue() {
		rows = append(rows, component.KeyValue{Key: screen.SSHRootKey, Value: rootWords(v)})
	}
	if a.PasswordsOn() != b.PasswordsOn() {
		v := off
		if a.PasswordsOn() {
			v = on
		}
		rows = append(rows, component.KeyValue{Key: screen.SSHPasswordKey, Value: v})
	}
	if v := usersValue(after); v != usersValue(before) {
		rows = append(rows, component.KeyValue{Key: screen.SSHUsersKey, Value: v})
	}
	return rows
}

// rootWords is PermitRootLogin's value v as Root SSH Login shows it.
func rootWords(v string) string {
	switch v {
	case "no":
		return disallowed
	case "yes":
		return allowed
	case sshchange.ForcedCommandsOnly:
		return commandsOnly
	}
	return keyOnly
}
