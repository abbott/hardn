# Auto Updates

The main menu's Auto Updates (5) reads the host, never `enableAutoUpdates`. It turns automatic updates on, and off where hardn turned them on; on Proxmox VE it changes nothing. Turning them on saves `enableAutoUpdates: true` where hardn.yml says false, and off saves false where it says true, so hardn.yml and the screen agree. Where hardn.yml can't be saved, on still turns them on, and its review says hardn.yml is not changed and why; off refuses.
