# Kernel

Kernel Settings shows 19 settings of the kernel (sysctl): redirects, source routing, SYN cookies, the reverse-path filter, kernel addresses and the kernel log, address randomizing, process tracing, BPF, and link and `/tmp` protection. Each row has its value, what it means and, below hardn's baseline, what hardn sets. A row reads every network interface and shows the weakest.

## The screen

- **Apply settings** writes only the settings below the baseline to hardn's own file, `/etc/sysctl.d/90-hardn.conf`, each under the value it had, sets each with `sysctl -w`, and reads each back. If one doesn't take, the file and every value are put back.
- **Remove settings** deletes the file and sets each earlier value again.
- **A stricter value is never lowered**, and hardn never changes forwarding or IPv6 router advertisements.
- **A host that routes** (forwarding on, or a Proxmox VE node) keeps Sending redirects and Reverse-path filter as they are. The rows say why.
- **A setting another file sets back** after hardn's (`99-sysctl.conf`) is shown with that file's name, and left. That is the way to keep a setting of your own.
- **With Process tracing set**, `gdb -p` and `strace -p` need root. The review says so before you answer.
- **In a container** the values are shown and nothing is set: the kernel is the host's.
- **On Alpine** with the `sysctl` service not enabled, the values are set now and not at boot. The screen says so, with the fix: `rc-update add sysctl boot`.

What differs by distribution: [platforms.md](platforms.md#kernel).

## On the main menu

- **Kernel** is on every host: "6 unset", "6 items applied" once hardn's file sets them, "baseline default" where the host met the baseline as it was, and "in a container" there. It counts 5 points of the [risk level](main-menu.md#the-risk-level).

## yml

```yaml
kernel: true
```

`true` puts Kernel Settings (main menu `4) Kernel`) in Run All. Off by default: hardn then sets no kernel setting unless you choose Apply settings on the screen, which works either way.

- Change it under `8) Configuration`, hardn.yml, [Edit a setting](configuration.md#editing-from-the-menu). Remove settings leaves it: set it to `false` too, or the next Run All applies the settings again.
- There is no list of settings to skip. To keep one of your own, set it in a file read after hardn's, such as `/etc/sysctl.d/99-sysctl.conf`: hardn shows it and leaves it.
