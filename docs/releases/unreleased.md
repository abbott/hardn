# hardn (next release)

> **Draft: every line is proposed until the maintainer approves the words.** At the release candidate this file becomes `docs/releases/v<x.y.z>.md`, the release's whole body, and this note is cut.

## Added

- **Security fixes.** With `checkCVEs: true`, Auto Updates lists the CVEs that waiting updates fix, and the main menu warns when there are any.
- **System Details shows fail2ban, AIDE and auditd** in a new Tools section, with the Markdown report and `details.tools` in the JSON document.

## Changed

- **A pending reboot hardn can't read on every start is a main menu warning**, "Pending reboot status unknown", with what to do; one it can't read once costs nothing. On Rocky, Alma, RHEL, CentOS Stream and Oracle, Auto Updates' Reboot check installs dnf-plugins-core, which the check needs.
- **The Auto Updates screen lists Disable updates only where it can be chosen.** Where the system turned updates on, there is no item, and the screen shows "Owner: System".
- **The Ansible `report` playbook reads `hardn status`.** Each host's file now holds the document as `hardn_status`, where it held `hardn_details`: the risk level, each control's state and hardn.yml's values, beside System Details (`hardn_status.details`). Hosts need hardn v0.13.0 or later.
- **The help page shows a systemd timer for `hardn status --save`**, beside the cron line, for a host with no cron.
- **hardn check compares every account's SSH keys**, not only those of admins and accounts with uid 0: a key on any account is a way in. Against an earlier baseline, the other accounts' keys show as added until you run `--accept`.
- **hardn check compares the preloaded libraries** in `/etc/ld.so.preload`, which every program loads. A baseline saved before doesn't have them: the result says so, and `--accept` adds them.
- **Auto Updates shows whether Debian and Ubuntu restart after an update**, as unattended-upgrades sets it, such as "Restarts: At 02:00"; hardn does not change it.
