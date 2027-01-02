# System Details

## Listening ports

As root, Listening Ports has a row for each service: its ports, and where they listen.

| Words | Meaning |
|---|---|
| `all addresses` | on every address of the host |
| `local only` | reachable from the host itself alone |
| `192.0.2.20` | on that address alone |
| `not at boot` | running now, but not set to start at boot |
| `no service` | started in a login, such as over SSH, and run by no service |

- **The name is the one `systemctl` takes**, or `rc-service` on Alpine. If you don't need a service, turn it off by that name: `sudo systemctl disable --now cockpit.socket`.
- **A name ending in `.socket`** is a port systemd holds, to start the service when something connects.
- **A program's own name** shows where it isn't a service of the host, such as a container's or a cron job.
- **A container's port that says `local only`** can still be reached from the same network where Docker is older than 28: [Firewall](firewall.md#the-screen).
- **On Alpine**, a program started in a login shows its name alone: Alpine keeps no record of it.
- **A port a program only sends from** is listed too, such as rsyslog's when it forwards logs over UDP.
- **Not as root**, each port is listed with its address: only root can see every program.

## Markdown report

`sudo hardn system-details --output markdown > web-01.md` writes a report to hand to an auditor or a manager, as one Markdown document:

- the host, its platform and whether hardn supports it;
- the risk level, and each thing that raised it;
- each control's status, with the evidence it was read from (SSH Login, SSH Auth and SSH Port each on its own row, and "Configured" in words);
- the findings, and any check that failed;
- System Details: addresses, users, CPU and load, disk, memory, last login;
- Tools: whether fail2ban, AIDE and auditd are installed and at work. hardn reads them and never installs or configures them.

It changes nothing and exits 0 whatever it found. It doesn't need root, but without root what only root can read shows Unknown, and the report says so. It reads hardn.yml; a hardn.yml that doesn't load is an error (exit 1).

The document has no color. Text read from the host is escaped or shown as code, so a hostname or a file's content can't add formatting, links or HTML to the report.
