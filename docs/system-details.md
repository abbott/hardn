# System Details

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
