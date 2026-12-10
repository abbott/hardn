# hardn (next release)

> **Draft: every line is proposed until the maintainer approves the words.** At the release candidate this file becomes `docs/releases/v<x.y.z>.md`, the release's whole body, and this note is cut.

## Changed

- **`sshConfigFile` is no longer used.** It never chose where hardn writes SSH settings. Configuration no longer shows it, and a new hardn.yml leaves it out. Where hardn.yml names a file other than `/etc/ssh/sshd_config.d/hardn.conf`, hardn says so at start; delete the line.
- **Move old settings no longer moves a v0.3.x drop-in at the path `sshConfigFile` named.** It still moves `manage.conf` and `hardn.conf`.
