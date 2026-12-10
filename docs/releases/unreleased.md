# hardn (next release)

> **Draft: every line is proposed until the maintainer approves the words.** At the release candidate this file becomes `docs/releases/v<x.y.z>.md`, the release's whole body, and this note is cut.

## Added

- **`hardn status` shows how a host stands**, as the main menu does: the risk level, each control's state, and what lowers the level. `--output json` prints it for a program to read, with hardn.yml's values and System Details, and as root `hardn check`'s differences. It changes nothing and exits 0. It runs without root, but then what only root can read shows Unknown: run it as root for a true reading.

## Changed

- **`sshConfigFile` is no longer used.** It never chose where hardn writes SSH settings. Configuration no longer shows it, and a new hardn.yml leaves it out. Where hardn.yml names a file other than `/etc/ssh/sshd_config.d/hardn.conf`, hardn says so at start; delete the line.
- **Move old settings no longer moves a v0.3.x drop-in at the path `sshConfigFile` named.** It still moves `manage.conf` and `hardn.conf`.

## Fixed

- **A port Docker publishes said Unknown, or Blocked for a swarm service, though anyone could reach it.** It now says Not filtered, as a warning, with `docker-proxy` or `dockerd`. Where Docker's `DOCKER-USER` chain has rules, it says Unknown, now with the program.
- **Turning ufw on no longer lists Docker's published ports as ones it would block.** Docker sends them to the container before ufw's rules.
- **The warning that a change was rolled back came back on every start of `sudo hardn`.** It now shows in the main menu, above the options, and is cleared once the main menu has drawn it on a terminal. The other change notices, such as a change waiting for confirmation, show there too, for as long as they apply.
