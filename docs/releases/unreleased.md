# hardn (next release)

> **Draft: every line is proposed until the maintainer approves the words.** At the release candidate this file becomes `docs/releases/v<x.y.z>.md`, the release's whole body, and this note is cut.

## Added

- **Restore a backup run.** Each run in Backup (7) now has Restore files, which puts its files back as they were before that change. You see each difference first, then confirm, and a restore can be undone. See [Restoring a run](../backup.md#restoring-a-run).

## Changed

- **Listening ports show the service behind them.** System Details has a row for each service, with its ports and where they listen, and says when it isn't set to start at boot, or runs under no service. Firewall names every service on a port, where it named one program. Cockpit on Rocky, listed as "systemd" before, is now "cockpit.socket". See [Listening ports](../system-details.md#listening-ports).
