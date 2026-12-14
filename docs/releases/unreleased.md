# hardn (next release)

> **Draft: every line is proposed until the maintainer approves the words.** At the release candidate this file becomes `docs/releases/v<x.y.z>.md`, the release's whole body, and this note is cut.

## Changed

- **The Auto Updates screen lists Disable updates only where it can be chosen.** Where the system turned updates on, there is no item, and the screen shows "Owner: System".
- **The Ansible `report` playbook reads `hardn status`.** Each host's file now holds the document as `hardn_status`, where it held `hardn_details`: the risk level, each control's state and hardn.yml's values, beside System Details (`hardn_status.details`). Hosts need hardn v0.13.0 or later.
- **The help page shows a systemd timer for `hardn status --save`**, beside the cron line, for a host with no cron.
