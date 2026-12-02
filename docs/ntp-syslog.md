# NTP and Syslog

## Syslog Settings

Syslog Settings sends every message the host logs to each syslog server `hardn.yml` names ([`syslogServers`](#syslog), one to four). The screen has no form: add the servers under `8) Configuration`, hardn.yml, Edit a setting, or type them in the file.

- **Set servers** makes hardn's own file, `/etc/rsyslog.d/60-hardn-forward.conf`, hold exactly `hardn.yml`'s list, has rsyslogd check it (`rsyslogd -N1`), restarts rsyslog, then logs one line, `log forwarding set`, for you to find on each server. Adding or removing a server is the same one change. A failed check or restart puts everything back. On a host with journald alone it installs rsyslog first (not on Proxmox, where hardn installs no package); for TLS, `rsyslog-gnutls`. On Alpine it adds one `-R <server>:<port>` for each server, and `-L`, to busybox syslogd's options.
- **A list hardn can't set whole is refused**, before anything is asked: an entry that is not valid, a CA file that is not there, a TCP or TLS server on Alpine.
- **Stop forwarding** takes out every server hardn set, and nothing else, and restarts the logger. rsyslog stays installed.
- **Servers set by a file hardn didn't write are shown, never changed.** Set servers is then unavailable.
- **Each Server row** ends in its connection: Open, or unreachable, for TCP and TLS. The host can't know what the server received: look for the test line there. UDP has no connection: its row says losses are unseen.
- **One server unreachable makes the row Partial**, "1 of 3 unreachable". Where two servers given by name share a port and one connection is open, hardn can say how many are open, not which: "1 of 2 open".
- **On the main menu** a Syslog row shows only with a problem: a server unreachable, servers that are not `hardn.yml`'s, settings hardn can't read, or no forwarding where `hardn.yml` names a server. It never changes the risk level.
- It forwards the host's logs, not hardn's audit log (`/var/log/hardn/audit.jsonl`).

## NTP Settings

NTP Settings shows which service keeps the host's time (chrony, systemd-timesyncd, or busybox ntpd on Alpine), whether it runs, whether the clock is in sync and to which server. It sets the servers `hardn.yml` names ([`ntpServers`](#ntp)) on that service. The screen has no form: add the servers under `8) Configuration`, hardn.yml, Edit a setting, or type them in the file.

- **Set servers** makes the service use your servers in place of its own. Servers handed out by DHCP stay. What is written differs by service: [platforms.md](platforms.md#ntp).
- **Remove servers** undoes only what hardn set: the host's own servers are used again, each file as it was.
- **hardn installs, starts and swaps no time service.** With none, or one that is not running, Set servers is unavailable. In a container it is too: the host keeps the time.
- **Servers set by a file hardn didn't write are shown, never changed.** Set servers is then unavailable.
- **hardn's servers are plain NTP.** Where the host's own are authenticated (NTS, Ubuntu 26.04's default), the review says so before you answer.
- **Clock** is the service's or the kernel's own word, read again after each change. Right after a restart it can read "Not in sync" for a while.
- **On the main menu** an NTP row shows only with a problem: the clock not in sync, the service not running, servers that are not `hardn.yml`'s, or no time service where `hardn.yml` names servers. It never changes the risk level.

## yml

### Syslog

```yaml
syslogServers:
  - server: "192.0.2.50"            # IPv4 address or name
    port: 514                       # default 514; 6514 for tls
    protocol: tcp                   # udp, tcp or tls; default tcp
  - server: "logs.example.net"
    protocol: tls
    caFile: "/etc/ssl/example-ca.pem" # tls only
```

The syslog servers Syslog Settings (main menu `8) Configuration`, then 3) and Run All send the host's logs to: one to four, each sent every message. Nothing is set by default: with no list, or an empty one, hardn changes nothing.

- **`server`** is an IPv4 address or a host name. An IPv6 address isn't set yet.
- **`protocol`** is `udp`, `tcp` or `tls`, in lower case, and may differ from server to server. UDP and TCP are not encrypted, and UDP doesn't notice a lost message. On Alpine only `udp` is set: busybox syslogd has no other.
- **`tls`** needs the server's name, as its certificate has it, and **`caFile`**: the CA's certificate, a file already on the host, each TLS server's own. hardn checks the server's certificate against it and sends no client certificate.
- **A list hardn doesn't accept is refused whole**, saying which entry ("server 2: port is not between 1 and 65535"), and nothing is written. That is more than four servers, a block with no `server`, the same address and port twice (whatever the protocol), or a value that is not plain: only letters, digits, dots and hyphens in `server`, and letters, digits and `._+-/` in `caFile`. One TCP or TLS server on Alpine, or one missing CA file, refuses the list too: hardn never sets part of it.
- **Each server has its own queue**, in memory, so that one that is away does not hold up the others or the host's own log files: rsyslog keeps retrying it, and drops that server's messages once the queue is full.
- Edit the list under `8) Configuration`, hardn.yml, [Edit a setting](configuration.md#editing-from-the-menu). Stop forwarding leaves it: remove the servers too, or the next Run All sets them again.

What changes on each distribution: [platforms.md](platforms.md#syslog).

### NTP

```yaml
ntpServers:
  - "192.0.2.10"
  - "192.0.2.11"
```

The time servers NTP Settings (main menu `8) Configuration`, then 2) and Run All set on the host's time service, in place of its own. Nothing is set by default: with none, hardn changes nothing.

- **One to four servers**, each an IPv4 address or a host name, in the order the service is given them. An IPv6 address isn't set yet. A name needs DNS before the clock is set.
- **A value hardn doesn't accept is refused**, and nothing is written: the names go into the service's settings, so only letters, digits, dots and hyphens. No options (`prefer`, `nts`): hardn writes plain NTP servers.
- Edit the list under `8) Configuration`, hardn.yml, [Edit a setting](configuration.md#editing-from-the-menu). Remove servers leaves it: take the servers out too, or the next Run All sets them again.

What changes on each distribution: [platforms.md](platforms.md#ntp).
