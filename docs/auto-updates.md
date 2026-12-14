# Auto Updates

The main menu's Auto Updates (5) reads the host, never `enableAutoUpdates`. It turns automatic updates on, and off where hardn turned them on; on Proxmox VE it changes nothing. Turning them on saves `enableAutoUpdates: true` where hardn.yml says false, and off saves false where it says true, so hardn.yml and the screen agree. Where hardn.yml can't be saved, on still turns them on, and its review says hardn.yml is not changed and why; off refuses.

Where the host restarts itself after an update, Auto Updates shows when, in a Restarts row: on Debian and Ubuntu from unattended-upgrades, on Rocky, Alma, RHEL, CentOS Stream and Oracle from dnf-automatic. hardn does not change it. To set it on Debian and Ubuntu: [Debian and Ubuntu](platforms.md#debian-and-ubuntu).

On Rocky, Alma, RHEL, CentOS Stream and Oracle where dnf-plugins-core is not installed, hardn can't tell whether a reboot is pending. Auto Updates then shows a dnf-plugins-core row, "Not installed", and a last option, Reboot check, which installs the package after showing what would change. It installs dnf-plugins-core and the packages it needs, such as python3-dnf-plugins-core, and is not part of Run All. Once installed, the row and the option are gone.
