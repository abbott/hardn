package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"go.yaml.in/yaml/v3"

	"github.com/abbott/hardn/pkg/ui/prompt"
)

// UfwAppProfile represents a UFW application profile
type UfwAppProfile struct {
	Name        string   `yaml:"name"`
	Title       string   `yaml:"title"`
	Description string   `yaml:"description"`
	Ports       []string `yaml:"ports"`
	// Interface limits the profile's rule to one network interface, such
	// as tailscale0; "" (left out) is every interface.
	Interface string `yaml:"interface,omitempty"`
}

// defaultLogFile is the log hardn writes, and logFile's default.
const defaultLogFile = "/var/log/hardn.log"

// Config represents the main configuration structure
type Config struct {
	// Basic Configuration
	// Username is deprecated for users (_internal/docs/engineering/engine/design-users-list.md,
	// decision 1 (a)): still read, with sshKeys and adminNoPassword as one
	// entry where the file has no users (UserList), and not written when
	// empty, so a hardn.yml hardn creates holds none.
	Username string `yaml:"username,omitempty"`
	// LogFile is retired (decision 6 (a)): hardn always writes /var/log/hardn.log, and
	// warns where this names another path. SaveConfig writes it only then.
	LogFile       string `yaml:"logFile,omitempty"`
	DryRun        bool   `yaml:"dryRun"`
	EnableBackups bool   `yaml:"enableBackups"`
	BackupPath    string `yaml:"backupPath"`
	// ConfirmTimeout is the confirm window of a lockout-risk change
	// (decision §3.14): whole seconds ("180") or a duration ("3m"), read
	// with revert.ParseTimeout, at least revert.MinTimeout; "" is the
	// default, 180 s. The --confirm-timeout flag wins over it
	// (revert.ResolveTimeout; engine.ConfirmTimeout). Not written when
	// unset, so a legacy save writes no new key.
	ConfirmTimeout string `yaml:"confirmTimeout,omitempty"`
	// CheckReleases turns the release check on: at the main menu hardn
	// then asks GitHub for the latest release's tag, at most once a day,
	// and says so in one line when a newer one is out (pkg/version's
	// Checker; _internal/docs/engineering/engine/screen-release-check.md). False, the default,
	// hardn makes no network request. Written either way, so that a
	// hardn.yml hardn creates holds the key
	// (_internal/docs/engineering/engine/design-release-ask.md).
	CheckReleases bool `yaml:"checkReleases"`
	// CheckCVEs turns the CVE check on: hardn then fetches the host's
	// release's vulnerability data from its vendor, at most once a day
	// (pkg/cve/fetch; _internal/docs/engineering/engine/design-cve.md, D2 (a)). False, the
	// default, nothing is requested and no CVE cache is read. Never
	// asked; written either way, as CheckReleases is, so that a hardn.yml
	// hardn creates holds the key.
	CheckCVEs bool `yaml:"checkCVEs"`
	// StatusGroup is the group that reads hardn status --save's file
	// besides root (statusgroup.go;
	// _internal/docs/engineering/engine/design-status.md, D3): a group's
	// name; "", the default, root's group alone. Not written when unset.
	// Read it through StatusGroupAsked.
	StatusGroup string `yaml:"statusGroup,omitempty"`

	// Network Configuration
	Nameservers []string `yaml:"nameservers"`

	// SSH Configuration
	SshPort         int  `yaml:"sshPort"`
	PermitRootLogin bool `yaml:"permitRootLogin"`
	// SshAllowedUsers are the accounts sshd lets log in: hardn's one
	// AllowUsers line (allowedusers.go). None, the default: no line,
	// anyone. The SSH screen's Allowed users saves it. Not written when
	// unset.
	SshAllowedUsers AllowedUsers `yaml:"sshAllowedUsers,omitempty"`
	// SshListenAddress are the addresses sshd listens on: hardn's
	// ListenAddress lines (listenaddress.go). None, the default: nothing
	// asked. Run All narrows sshd to them; the SSH screen's Listen address
	// saves it. Not written when unset. Read it through ListenAsked.
	SshListenAddress ListenAddresses `yaml:"sshListenAddress,omitempty"`

	// User Configuration
	// Users are the admins Run All and -c create, each with their own keys
	// (users.go; _internal/docs/engineering/engine/design-users-list.md). None, the default,
	// hardn creates no one. Written either way, so that a hardn.yml hardn
	// creates holds the key. Read it through UserList or UsersAsked.
	Users Users `yaml:"users"`
	// AdminNoPassword and SshKeys are deprecated for users, as Username
	// is: the one user's opt-in to admin rights that ask no password (it
	// replaced sudoNoPassword, retired: retired.go), and their keys. Not
	// written when empty.
	AdminNoPassword bool     `yaml:"adminNoPassword,omitempty"`
	SshKeys         []string `yaml:"sshKeys,omitempty"`

	// Firewall Configuration
	// UfwAppProfiles represents UFW application profiles
	UfwAppProfiles []UfwAppProfile `yaml:"ufwAppProfiles"`
	// UfwTrustedInterfaces are network interfaces everything arriving on
	// gets through ufw, such as tailscale0 ("ufw allow in on <name>"; the
	// maintainer, 2026-11-07). Left out when there are none.
	UfwTrustedInterfaces []string `yaml:"ufwTrustedInterfaces,omitempty"`

	// Syslog Settings
	// SyslogServers names the syslog servers the host's logs go to, one to
	// four (the maintainer, 2026-11-14; logforward.go). None, the default,
	// hardn changes nothing. Not written when unset.
	SyslogServers SyslogServers `yaml:"syslogServers,omitempty"`

	// NTP Settings
	// NTPServers names the time servers the host's time service is set to
	// use, one to four (the maintainer, 2026-11-14; timesync.go). None, the
	// default, hardn changes nothing. Not written when unset.
	NTPServers NTPServers `yaml:"ntpServers,omitempty"`

	// Kernel Settings
	// KernelSettings puts Kernel Settings in Run All and on the main menu
	// (the maintainer, 2026-11-14; gallery-sysctl.md, decisions 17 and 18).
	// False, the default, hardn changes nothing there; the screen's Apply
	// settings works either way. Not written when false.
	KernelSettings bool `yaml:"kernel,omitempty"`

	// Feature Toggles
	EnableAutoUpdates  bool `yaml:"enableAutoUpdates"`
	EnableUfwSshPolicy bool `yaml:"enableUfwSshPolicy"`
	ConfigureDns       bool `yaml:"configureDns"`
	// DisableRootSSH is deprecated for permitRootLogin
	// (_internal/docs/engineering/engine/design-root-login-key.md, decision 2 (a)): still read,
	// true as permitRootLogin: "no" where the file has no permitRootLogin
	// line (RootLoginAsked), and not written when false, so a hardn.yml
	// hardn creates holds none.
	DisableRootSSH bool `yaml:"disableRootSSH,omitempty"`

	// loaded is what the YAML said beyond the fields: permitRootLogin's
	// string value and the deprecated forms read, and the path LoadConfig
	// read (rootlogin.go).
	loaded loaded
}

// Default configuration
func DefaultConfig() *Config {
	return &Config{
		// Basic Configuration: no username (refactor plan §3.11)
		LogFile:       defaultLogFile,
		DryRun:        false,
		EnableBackups: true,
		BackupPath:    "/var/backups/hardn",

		// Network Configuration
		// Nameservers: []string{"1.1.1.1", "1.0.0.1"},

		// SSH Configuration
		SshPort:         22,
		PermitRootLogin: false,

		// User Configuration
		Users:   Users{},
		SshKeys: []string{},

		// Firewall Configuration
		UfwAppProfiles: []UfwAppProfile{},

		// Feature Toggles
		EnableAutoUpdates:  false,
		EnableUfwSshPolicy: false,
		ConfigureDns:       false,
		DisableRootSSH:     false,
	}
}

// ConfigFileSearchPath returns an ordered list of paths to search for the config file
// Modifications for pkg/config/config.go

// Update the ConfigFileSearchPath function to be more explicit about priority
func ConfigFileSearchPath(explicitPath string) []string {
	// If an explicit path is provided via command line, that takes precedence
	if explicitPath != "" {
		return []string{explicitPath}
	}

	// Check for environment variable - this should have second highest priority
	envPath := os.Getenv("HARDN_CONFIG")
	if envPath != "" {
		// Return only this path - no fallback if using environment variable
		return []string{envPath}
	}

	// If no explicit path or environment variable, use default search paths
	return defaultSearchPath()
}

// defaultSearchPath is where hardn looks for its configuration when neither
// -f nor HARDN_CONFIG names it, in order: system-wide, the two home files,
// the working directory. FindConfigFile and ConfigFileSearchPath both walk
// it, so they find the same file.
func defaultSearchPath() []string {
	searchPaths := []string{
		"/etc/hardn/hardn.yml", // System-wide config
	}

	homeDir, err := os.UserHomeDir()
	if err == nil {
		searchPaths = append(searchPaths, filepath.Join(homeDir, ".config/hardn/hardn.yml"))
		searchPaths = append(searchPaths, filepath.Join(homeDir, ".hardn.yml"))
	}
	return append(searchPaths, "./hardn.yml")
}

// FoundBy is how FindConfigFile looked for hardn.yml.
type FoundBy uint8

const (
	FoundNone   FoundBy = iota // neither -f nor HARDN_CONFIG, and no file on the search path
	FoundFlag                  // -f/--config named it
	FoundEnv                   // HARDN_CONFIG named it
	FoundSearch                // the first file of the search path (defaultSearchPath)
)

// Found is what FindConfigFile found: the file and how it was looked for.
// Exists is false for FoundNone, and for a file -f or HARDN_CONFIG names
// that is not there, as no other place is looked at then.
type Found struct {
	Path   string
	By     FoundBy
	Exists bool
}

// String is what hardn says of f once, on stderr (cmd/hardn), in the words
// FindConfigFile printed itself before (_internal/docs/engineering/engine/legacy-left.md,
// decision 4 (a), adopted 2026-11-04).
func (f Found) String() string {
	switch {
	case f.By == FoundFlag && f.Exists:
		return "Using configuration from command-line flag: " + f.Path
	case f.By == FoundFlag:
		return "Configuration file specified by command-line flag not found: " + f.Path
	case f.By == FoundEnv && f.Exists:
		return "Using configuration from HARDN_CONFIG environment variable: " + f.Path
	case f.By == FoundEnv:
		return "Configuration file specified by HARDN_CONFIG environment variable not found: " + f.Path
	case f.By == FoundSearch:
		return "Using configuration from: " + f.Path
	}
	return "No configuration file found in any location"
}

// NoneLoaded is what hardn says once a run goes on with the defaults, the
// offer to create hardn.yml declined.
const NoneLoaded = "Using default configuration (no config file found)"

// FindConfigFile finds hardn.yml: explicitPath (-f) when given, else
// HARDN_CONFIG when set, neither then falling back elsewhere when its file
// is not there, else the first file of the search path. It says nothing:
// cmd/hardn says what it found (Found.String).
func FindConfigFile(explicitPath string) Found {
	if explicitPath != "" {
		_, err := os.Stat(explicitPath)
		return Found{Path: explicitPath, By: FoundFlag, Exists: err == nil}
	}
	if envPath := os.Getenv("HARDN_CONFIG"); envPath != "" {
		_, err := os.Stat(envPath)
		return Found{Path: envPath, By: FoundEnv, Exists: err == nil}
	}
	for _, path := range defaultSearchPath() {
		if _, err := os.Stat(path); err == nil {
			return Found{Path: path, By: FoundSearch, Exists: true}
		}
	}
	return Found{}
}

// helper function to use with LoadConfig
func LoadConfigWithEnvPriority(filePath string) (*Config, error) {
	// Start with default config
	config := DefaultConfig()

	// Find config file with proper priority
	found := FindConfigFile(filePath)

	if !found.Exists {
		// No config file found, check if we should create one
		if ShouldCreateDefaultConfig() {
			path := GetDefaultConfigLocation()
			if err := CreateDefaultConfig(path, config); err != nil {
				return nil, fmt.Errorf("failed to create default config at %s: %w", path, err)
			}
			config.setPath(path)
			if data, err := os.ReadFile(path); err == nil {
				config.setLoaded(path, data) // what was created, for LoadedFrom
				config.loaded.set = setOf(data)
			}
			return config, nil
		}

		// Not creating one: the defaults (cmd/hardn says NoneLoaded).
		return config, nil
	}

	return readConfigFile(found.Path)
}

// readConfigFile reads the configuration file at path as LoadConfig reads
// the file it finds: the defaults, then the file's keys, and the path and
// bytes read recorded (setLoaded).
func readConfigFile(path string) (*Config, error) {
	return readConfigFileWith(path, os.ReadFile)
}

// readConfigFileWith is readConfigFile with the read of the file's bytes.
func readConfigFileWith(path string, read func(string) ([]byte, error)) (*Config, error) {
	config := DefaultConfig()

	// Read the found config file
	data, err := read(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file %s: %w", path, err)
	}

	// Parse YAML
	if err := yaml.Unmarshal(data, config); err != nil {
		return nil, fmt.Errorf("failed to parse YAML in config file %s: %w", path, err)
	}
	config.setLoaded(path, data)

	return config, nil
}

// LoadConfig loads hardn's configuration as LoadConfigWithEnvPriority
// finds it (-f, HARDN_CONFIG, then the search path). It runs nothing: origin/main's su - probe of the sudo
// user's login shell for HARDN_CONFIG, and the notice after it, are gone
// (refactor plan slice 9, unit (d), decision 4; side-effects row 5).
func LoadConfig(filePath string) (*Config, error) {
	return LoadConfigWithEnvPriority(filePath)
}

// LoadExisting loads hardn's configuration as LoadConfig does where a file
// is found (-f, HARDN_CONFIG, then the search path), and is the defaults
// where none is: it never offers to create one, and so writes nothing. A
// file -f or HARDN_CONFIG names that is not there is an error wrapping
// fs.ErrNotExist, as FindConfigFile does not look elsewhere for it.
// -n's load (cmd/hardn's loadExisting): under -n hardn writes nothing.
func LoadExisting(filePath string) (*Config, error) {
	return loadExisting(filePath, os.ReadFile)
}

// MaxQuickRead is the most of hardn.yml that LoadExistingQuick reads.
const MaxQuickRead = 1 << 20

// LoadExistingQuick is LoadExisting for --version and --help, which must
// never wait on hardn.yml or grow with it: a file that is not a regular
// file (a FIFO, a device), or is larger than MaxQuickRead, is an error,
// found without blocking on it.
func LoadExistingQuick(filePath string) (*Config, error) {
	return loadExisting(filePath, readQuick)
}

// readQuick reads the regular file at path, MaxQuickRead bytes at most. It
// opens without blocking, so a FIFO with no writer is refused and not
// waited on, and checks the file it opened, not the name.
func readQuick(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- hardn.yml, where the operator says it is
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxQuickRead+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxQuickRead {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, MaxQuickRead)
	}
	return data, nil
}

func loadExisting(filePath string, read func(string) ([]byte, error)) (*Config, error) {
	cfg := DefaultConfig()
	found := FindConfigFile(filePath)
	switch {
	case found.Exists:
		var err error
		if cfg, err = readConfigFileWith(found.Path, read); err != nil {
			return nil, err
		}
	case filePath != "":
		return nil, fmt.Errorf("config: %s (-f): %w", filePath, fs.ErrNotExist)
	case os.Getenv("HARDN_CONFIG") != "":
		return nil, fmt.Errorf("config: %s (HARDN_CONFIG): %w", os.Getenv("HARDN_CONFIG"), fs.ErrNotExist)
	}
	return cfg, nil
}

// GetDefaultConfigLocation returns the appropriate location for a new config file
// based on whether the user is root or not
func GetDefaultConfigLocation() string {
	// Check if running as root
	if os.Geteuid() == 0 {
		// Create in system location if root
		return "/etc/hardn/hardn.yml"
	}

	// Otherwise, create in user's home directory
	homeDir, err := os.UserHomeDir()
	if err != nil {
		// Fallback to current directory if can't determine home
		return "./hardn.yml"
	}

	// Use XDG config directory
	configDir := filepath.Join(homeDir, ".config/hardn")
	return filepath.Join(configDir, "hardn.yml")
}

// FirstRunQuestion is the first-run question, asked when no hardn.yml is
// found (ShouldCreateDefaultConfig), on the prompt kit: Ask writes it with
// one space after it, ending at its colon as every prompt does.
const FirstRunQuestion = "No configuration file found. Would you like to create one? [Y/n]:"

// ShouldCreateDefaultConfig asks the first-run question, and reports
// whether to create hardn.yml: Enter, y or yes. It is asked only when
// stdin and stdout are both a terminal (terminals): without one hardn
// never prompts (brief Phase 3), and the answer is no. The end of the
// input (Ctrl-D, or the end of a pipe) is no as well, where origin/main
// took it for the default, yes (refactor plan, next/p3-startup): either
// way nothing is written and LoadConfig returns the defaults, as for a
// declined question. Ctrl-C ends hardn by SIGINT (prompt.Reraise), as at
// every prompt, so that a shell running hardn in a loop or a script stops,
// and nothing is written.
//
// Ask discards what was typed before the question shows (brief 1C): a key
// pressed while hardn started is not taken for the answer.
func ShouldCreateDefaultConfig() bool {
	if !terminals() {
		return false
	}
	response, err := input().Ask(stdout(), FirstRunQuestion)
	if errors.Is(err, prompt.ErrInterrupted) {
		interrupted()
	}
	if err != nil {
		return false // the end of the input, or a failed read or write
	}
	switch strings.TrimSpace(strings.ToLower(response)) {
	case "", "y", "yes":
		return true
	}
	return false
}

// CreateDefaultConfig creates a default configuration file at the specified path
// with optional interactive configuration
func CreateDefaultConfig(path string, config *Config) error {
	// Create directory if it doesn't exist
	dir := filepath.Dir(path)
	if dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create directory for config file at %s: %w", dir, err)
		}
	}

	// Ask for basic configuration if interactive
	if isInteractive() {
		// Ask for username: none by default (refactor plan §3.11, "george"
		// dropped), so that -c asks for -u and the screens for a name. It
		// and the key asked below are written as one users entry
		// (_internal/docs/engineering/engine/design-users-list.md, decision 6 (a)).
		fmt.Fprint(stdout(), "Enter default username (optional, press Enter to skip): ")
		username := strings.TrimSpace(readAnswer())
		if username != "" {
			config.Users = Users{{Name: username}}
		}

		// Ask for SSH port
		fmt.Fprintf(stdout(), "Enter SSH port [%d]: ", config.SshPort)
		portStr := readAnswer()
		portStr = strings.TrimSpace(portStr)
		if portStr != "" {
			var port int
			if _, err := fmt.Sscanf(portStr, "%d", &port); err == nil {
				config.SshPort = port
			}
		}

		// Ask for automatic updates
		fmt.Fprint(stdout(), "Enable automatic security updates? [y/N]: ")
		autoUpdates := readAnswer()
		autoUpdates = strings.TrimSpace(strings.ToLower(autoUpdates))
		config.EnableAutoUpdates = (autoUpdates == "y" || autoUpdates == "yes")

		// Ask for the user's SSH key. With no username there is no user to
		// give it to: it is not saved, said.
		fmt.Fprint(stdout(), "Add SSH public key (optional, press Enter to skip): ")
		switch sshKey := strings.TrimSpace(readAnswer()); {
		case sshKey == "":
		case username == "":
			fmt.Fprintln(stdout(), keyNotSaved)
		default:
			config.Users[0].SshKeys = []string{sshKey}
		}

		// Ask for one NTP server and one syslog server, each checked
		// and asked again when refused (design-config-edit.md, decisions
		// 9 to 11). They only fill hardn.yml.
		if server := askServer("Enter NTP server (optional, press Enter to skip): ", checkNTPAnswer); server != "" {
			config.NTPServers = NTPServers{server}
		}
		if answer := askServer("Enter syslog server (optional, press Enter to skip): ", checkSyslogAnswer); answer != "" {
			server, _ := parseSyslogAnswer(answer)
			config.SyslogServers = SyslogServers{askSyslogProtocol(server)}
		}

		// Ask for the release check, last: Enter is yes, the end of the
		// input no.
		fmt.Fprintf(stdout(), "%s ", ReleaseQuestion())
		if line, ended := readLine(); !ended || strings.TrimSpace(line) != "" {
			config.CheckReleases = releaseAnswer(line)
		}
	}

	// Save config
	if err := SaveConfig(config, path); err != nil {
		return fmt.Errorf("failed to save default config to %s: %w", path, err)
	}

	fmt.Fprintf(stdout(), "Created configuration file at %s\n", path)

	// Ensure the example config exists and tell the user about it
	if err := ensureExample(); err == nil {
		fmt.Fprintf(stdout(), "A complete example configuration with all options is available at %s\n", ExampleConfigPath)
	}

	// Say where the servers given are set: only those given.
	switch ntp, syslog := len(config.NTPServers) > 0, len(config.SyslogServers) > 0; {
	case !isInteractive():
	case ntp && syslog:
		fmt.Fprintln(stdout(), "Run All sets the NTP and syslog servers.")
	case ntp:
		fmt.Fprintln(stdout(), "Run All sets the NTP server.")
	case syslog:
		fmt.Fprintln(stdout(), "Run All sets the syslog server.")
	}

	return nil
}

// keyNotSaved is the line for a first-run key given with no username.
const keyNotSaved = "No username given: the key isn't saved."

// The lines that refuse a first-run server answer.
const (
	refusedIPv6 = "An IPv6 address, which hardn does not set yet."
	refusedHost = "Not an IPv4 address or a host name."
	refusedPort = "Not a port between 1 and 65535."
)

// askServer asks question until check refuses nothing, and returns the
// answer, trimmed; "" for Enter alone, which skips. A refused answer gets
// check's one line and the question again. The end of the input skips
// too, so it is never asked without end.
func askServer(question string, check func(string) string) string {
	for {
		fmt.Fprint(stdout(), question)
		line, ended := readLine()
		answer := strings.TrimSpace(line)
		if answer == "" {
			return ""
		}
		why := check(answer)
		if why == "" {
			return answer
		}
		fmt.Fprintln(stdout(), why)
		if ended {
			return ""
		}
	}
}

// refusedAddress is the line for a server hardn does not set.
func refusedAddress(server string) string {
	if _, _, err := ResolveHost(server); errors.Is(err, ErrHostIPv6) {
		return refusedIPv6
	}
	return refusedHost
}

// checkNTPAnswer checks one NTP server as ntpServers is checked
// (NTPServers.Resolve); "" is valid.
func checkNTPAnswer(answer string) string {
	if _, err := (NTPServers{answer}).Resolve(); err != nil {
		return refusedAddress(answer)
	}
	return ""
}

// checkSyslogAnswer checks one syslog server, host or host:port, as
// syslogServers is checked (SyslogServers.Resolve); "" is valid.
func checkSyslogAnswer(answer string) string {
	_, why := parseSyslogAnswer(answer)
	return why
}

// parseSyslogAnswer reads a first-run syslog answer, host or host:port,
// into a block of syslogServers: tcp, and port 514 unless one is given
// (both the block's defaults, so neither is written). The whole answer is
// tried as an address first, so that an IPv6 address gets its own
// refusal; then the last colon is the port's. why is the refusal, "" for
// none.
func parseSyslogAnswer(answer string) (server SyslogServer, why string) {
	server.Server = answer
	_, _, err := ResolveHost(answer)
	if i := strings.LastIndex(answer, ":"); err != nil && !errors.Is(err, ErrHostIPv6) && i >= 0 {
		port, perr := strconv.Atoi(answer[i+1:])
		if perr != nil || port < 1 || port > 65535 {
			return SyslogServer{}, refusedPort
		}
		server.Server, server.Port = answer[:i], port
	}
	if _, err := (SyslogServers{server}).Resolve(); err != nil {
		return SyslogServer{}, refusedAddress(server.Server)
	}
	return server, ""
}

// The first-run syslog protocol question and its refusals.
const (
	askProtocol  = "Syslog protocol (udp, tcp, tls) [tcp]: "
	askCAFile    = "Enter CA file: "
	refusedProto = "Not udp, tcp or tls."
	refusedNoCA  = "TLS needs a CA file."
)

// askSyslogProtocol asks the accepted server's protocol: Enter is tcp, the
// block's default, so tcp is not written; tls asks the CA file. A refused
// answer, or tls the block refuses (no CA file, an address, a CA file
// hardn does not write), gets one line and the protocol again. The end of
// the input keeps tcp, so it is never asked without end. A port the
// address carried is kept.
func askSyslogProtocol(server SyslogServer) SyslogServer {
	for {
		fmt.Fprint(stdout(), askProtocol)
		line, ended := readLine()
		proto := strings.ToLower(strings.TrimSpace(line))
		why := ""
		b := server
		switch proto {
		case "", LogTCP:
			return server
		case LogUDP:
			b.Protocol = LogUDP
			return b
		case LogTLS:
			b.Protocol = LogTLS
			if !ended {
				fmt.Fprint(stdout(), askCAFile)
				var ca string
				ca, ended = readLine()
				b.CAFile = strings.TrimSpace(ca)
			}
			why = tlsRefusal(b)
			if why == "" {
				return b
			}
		default:
			why = refusedProto
		}
		fmt.Fprintln(stdout(), why)
		if ended {
			return server
		}
	}
}

// tlsRefusal is the line refusing a tls block, "" for none: SyslogServers.
// Resolve's words for what is not valid.
func tlsRefusal(b SyslogServer) string {
	if b.CAFile == "" {
		return refusedNoCA
	}
	_, why := b.resolve()
	if why == "" {
		return ""
	}
	if strings.HasPrefix(why, "tls ") {
		why = "TLS " + strings.TrimPrefix(why, "tls ")
	} else {
		why = strings.ToUpper(why[:1]) + why[1:]
	}
	return why + "."
}

// ReleaseQuestion is the question that turns the release check on, its
// default yes (_internal/docs/engineering/engine/design-release-ask.md, decision 4 as the
// maintainer reversed it on 2026-11-16).
func ReleaseQuestion() string {
	return "Check for new hardn releases, once a day? [Y/n]:"
}

// releaseTakenNo is the line for an answer that is neither yes nor no.
const releaseTakenNo = "Taken as no."

// releaseAnswer reads an answer to ReleaseQuestion: Enter, y or yes is
// yes; n or no is no; anything else no, said (releaseTakenNo).
func releaseAnswer(answer string) bool {
	switch strings.TrimSpace(strings.ToLower(answer)) {
	case "", "y", "yes":
		return true
	case "n", "no":
		return false
	}
	fmt.Fprintln(stdout(), releaseTakenNo)
	return false
}

// AskCheckReleases asks ReleaseQuestion alone, on the prompt kit as the
// first-run question is asked, and returns the answer; answered is false
// at the end of the input or a failed read or write, where nothing is
// decided. Ctrl-C ends hardn, as at every prompt. The caller asks only
// where stdin and stdout are terminals.
func AskCheckReleases() (yes, answered bool) {
	response, err := input().Ask(stdout(), ReleaseQuestion())
	if errors.Is(err, prompt.ErrInterrupted) {
		interrupted()
	}
	if err != nil {
		return false, false
	}
	return releaseAnswer(response), true
}

// SaveConfig saves configuration to the specified file: the whole
// configuration, with dryRun as loaded, never the session's mode (slice 2b
// decision 8), so that -n, --dry-run=false and a toggle inside the session
// are never saved; only an edit of the file sets it.
func SaveConfig(config *Config, filePath string) error {
	saved := *config
	saved.DryRun = config.loaded.dryRun
	// logFile is retired: only a path the file itself named is written back, so that
	// its warning stays until the person removes it.
	if filepath.Clean(saved.LogFile) == defaultLogFile {
		saved.LogFile = ""
	}

	var n yaml.Node
	if err := n.Encode(&saved); err != nil {
		return fmt.Errorf("failed to marshal config to YAML: %w", err)
	}
	withoutDNSKeys(&n)
	data, err := yaml.Marshal(&n)
	if err != nil {
		return fmt.Errorf("failed to marshal config to YAML: %w", err)
	}

	// Create directory if it doesn't exist
	dir := filepath.Dir(filePath)
	if dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create directory %s for config: %w", dir, err)
		}
	}

	// Write file
	if err := os.WriteFile(filePath, data, 0644); err != nil {
		return fmt.Errorf("failed to write config file to %s: %w", filePath, err)
	}

	return nil
}

var (
	// isInteractive checks if we're running in an interactive terminal.
	// Tests replace it.
	isInteractive = func() bool {
		fileInfo, _ := os.Stdin.Stat()
		return (fileInfo.Mode() & os.ModeCharDevice) != 0
	}
	// terminals reports whether stdin and stdout are both a terminal,
	// where alone the first-run question is asked. Tests replace it.
	terminals = func() bool { return prompt.IsTerminal(os.Stdin) && prompt.IsTerminal(os.Stdout) }
	// ensureExample is CreateDefaultConfig's EnsureExampleConfigExists,
	// which writes /etc/hardn. Tests replace it.
	ensureExample = EnsureExampleConfigExists
	// input returns the Reader the prompts above read from: the
	// process-wide prompt.Stdin, which pkg/menu shares, so stdin has one
	// buffer (refactor plan risk R17). Tests replace it.
	input = prompt.Stdin
	// exit ends hardn. Tests replace it.
	exit = os.Exit
	// reraise ends hardn by SIGINT after Ctrl-C. Tests replace it.
	reraise = prompt.Reraise
)

var (
	// Stdout is where the first-run question, CreateDefaultConfig's
	// prompts and its lines are written; nil is os.Stdout as it is at each
	// write. cmd/hardn sets its own, inside its output frame.
	Stdout io.Writer
	// BeforeInterrupt runs when Ctrl-C at those prompts is about to end
	// hardn by SIGINT, after which nothing runs; nil does nothing. cmd/hardn
	// closes its output frame there.
	BeforeInterrupt func()
)

// stdout is Stdout, or os.Stdout.
func stdout() io.Writer {
	if Stdout != nil {
		return Stdout
	}
	return os.Stdout
}

// interrupted ends hardn after Ctrl-C at a prompt: BeforeInterrupt, then
// SIGINT (reraise), then exit status 130 if SIGINT cannot end it.
func interrupted() {
	if BeforeInterrupt != nil {
		BeforeInterrupt()
	}
	reraise()
	exit(prompt.ExitInterrupted)
}

// readAnswer reads one answer line through input. As with the bufio
// reader each prompt made before, the end of the input and a read error
// read as an empty answer, so the default applies, and nothing more is
// written. Nor does it discard typeahead, as the bufio reader did not:
// CreateDefaultConfig's questions follow one another with no long step
// between them, so an answer typed or pasted ahead is read by the
// question it was meant for (ShouldCreateDefaultConfig discards what was
// typed before the first question). Ctrl-C ends hardn as Ctrl-C ends any
// program, by SIGINT (prompt.Reraise), as the bufio reader's Ctrl-C did:
// a waiting parent sees it killed by the signal, so a shell running hardn
// in a loop or a script stops, and reports status 130 for it (brief
// Phase 3). If SIGINT cannot end it, it exits with 130.
func readAnswer() string {
	line, _ := readLine()
	return line
}

// readLine is readAnswer, also reporting whether the input ended or
// failed, after which no question is asked again.
func readLine() (line string, ended bool) {
	line, err := input().ReadLine()
	if errors.Is(err, prompt.ErrInterrupted) {
		interrupted()
	}
	return line, err != nil
}
