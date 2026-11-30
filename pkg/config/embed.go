// pkg/config/embed.go
package config

import (
	"fmt"
	"os"
	"path/filepath"
)

// ExampleConfigContent contains the example configuration file content
// This allows the example config to be embedded in the binary and written
// to the filesystem when necessary
const ExampleConfigContent = `# Hardn - Linux Hardening Configuration

#################################################
# Basic Configuration
#################################################
dryRun: false                     # Preview changes without applying them
enableBackups: true               # Backup files before modifying them
backupPath: "/var/backups/hardn"  # Path to store backups
checkReleases: false              # true: ask GitHub for the latest release's tag, at most once a day

#################################################
# Network Configuration
#################################################
nameservers:                      # DNS servers to configure
  - "1.1.1.1"
  - "1.0.0.1"

#################################################
# SSH Configuration
#################################################
sshPort: 22                       # SSH port (this is the authoritative SSH port used throughout the configuration)
                                  # Consider using a non-standard port (e.g., 2208) as a security measure

permitRootLogin: "no"             # Root's SSH login, which Run All sets: "no", "prohibit-password" (key only),
                                  # "forced-commands-only", or "yes" to leave it alone
sshConfigFile: "/etc/ssh/sshd_config.d/hardn.conf"  # SSH config file location
# The address sshd listens on, or a list of them. Left out: sshd's stay as they are.
# "0.0.0.0" alone is IPv4 only.
# sshListenAddress: "192.0.2.10"

#################################################
# User Configuration
#################################################
# The admins Run All and -c create, each with their own SSH keys. None by default.
# users:
#   - name: george
#     sshKeys:                      # every key is added
#       - "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... george@example.com"
#   - name: carol
#     adminNoPassword: true         # carol's admin rights ask no password (sudo NOPASSWD, doas nopass)
#     sshKeys:
#       - "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... carol@laptop"

#################################################
# Firewall Configuration
#################################################
# UFW application profiles - these will be written to /etc/ufw/applications.d/hardn
ufwAppProfiles:
  - name: LabHTTPS
    title: Lab Web Server (HTTPS)
    description: Lab Web server secure port
    ports:
      - "30443/tcp" # non-standard 443

#################################################
# Syslog
#################################################
# The syslog servers Syslog Settings (main menu 8, then 4) and Run All send the host's logs to. None by default.
# syslogServers:                    # one to four
#   - server: "192.0.2.50"          # IPv4 address or name
#     port: 514                     # default 514; 6514 for tls
#     protocol: tcp                 # udp, tcp or tls; default tcp
#   - server: "logs.example.net"
#     protocol: tls
#     caFile: "/etc/ssl/lab-ca.pem" # tls only: the CA file

#################################################
# NTP
#################################################
# The time servers NTP Settings (main menu 8, then 3) and Run All set on the host's time service, in place of its own. None by default.
# ntpServers:                       # one to four, each an IPv4 address or name
#   - "192.0.2.10"
#   - "192.0.2.11"

#################################################
# Kernel
#################################################
# true puts Kernel Settings (main menu 4) in Run All. Off by default.
# kernel: true

#################################################
# Feature Toggles
#################################################
enableUfwSshPolicy: false         # Configure UFW with SSH rules
configureDns: false               # Configure DNS settings
`

// ExampleConfigPath is where hardn writes its example configuration.
const ExampleConfigPath = "/etc/hardn/hardn.yml.example"

// EnsureExampleConfigExists writes the example configuration to
// ExampleConfigPath where no file is there (EnsureExampleConfigAt).
// cmd/hardn calls it once a command that writes hardn's log runs live,
// after the flags are parsed (refactor plan, next/p3-startup), and the
// first-run save after writing hardn.yml (CreateDefaultConfig).
func EnsureExampleConfigExists() error { return EnsureExampleConfigAt(ExampleConfigPath) }

// EnsureExampleConfigAt writes ExampleConfigContent to path, its directory
// made 0755 where missing and the file 0644, unless a file is there.
func EnsureExampleConfigAt(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("failed to create directory for example config: %w", err)
	}
	if err := os.WriteFile(path, []byte(ExampleConfigContent), 0644); err != nil {
		return fmt.Errorf("failed to write example config file: %w", err)
	}
	return nil
}
