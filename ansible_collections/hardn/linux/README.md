# hardn.linux

Ansible runs [hardn](https://github.com/abbott/hardn) on each host, one host and one flag at a time. hardn makes each change: it plans it, backs it up, and rolls it back when a step fails. Ansible picks the hosts and the schedule.

## Install

From git, where `<ref>` is a tag or a commit:

```sh
ansible-galaxy collection install git+https://github.com/abbott/hardn.git#/ansible_collections/hardn/linux/,<ref>
```

Release tarballs come later. hardn must already be installed on each host.

## Example

```yaml
- hosts: web
  tasks:
    - name: Set the nameservers and create the admin user
      ansible.builtin.include_role:
        name: hardn.linux.apply
      vars:
        hardn_controls: [dns, user]
        hardn_username: carol
```

`ansible-playbook --check` shows the plan (`hardn -n`) and applies nothing; `--diff` shows each change's diff.

## The `apply` role

| Option | Default | What it does |
|---|---|---|
| `hardn_controls` | (required) | Any of `dns` (`-g`), `user` (`-c`), `firewall` (`-w`), `root_login` (`-d`), `run_all` (`-r`), run in order |
| `hardn_username` | | The user `-c` creates (`-u`). Needed for `user` |
| `hardn_config_path` | | The hardn.yml to read (`-f`) |
| `hardn_bin` | `/usr/local/bin/hardn` | Where hardn is |
| `hardn_become` | `true` | Run hardn as root with `become` |

Each control is one call: `hardn <flag> --dry-run=false --yes --output json`. Nothing to do is ok; applied is changed. Anything else fails the task and stops the host's later controls. `hardn_results[<control>]` holds `rc`, `outcome`, `id`, `risk`, `changes` and `errors` from hardn's report.

## What it refuses

- **A change that could lock you out** (`PLAN_REFUSED`): "lockout risk: run it on a terminal". Turning root login off, enabling the firewall, and Run All's SSH and firewall rows stay manual: set those up at a terminal first.
- **A Run All row skipped**: failed, the rows named, never ok.
- **A change waiting for `hardn confirm`**, a rollback, or a plan that moved: failed. Run it again once it is resolved.
- **A report of another `schemaVersion`**: failed, never guessed.

There is no switch to turn these into ok. Ansible's own `ignore_errors` is there to go on.

## Notes

- Never wrap hardn in a pty, `script`, `-tt` or `expect`: hardn would take it for a terminal.
- Targets need python3. On Alpine, install it first.
- `--check` writes one line to hardn's audit log for each plan.
- ufw's limit rule may refuse a busy play. Keep ControlPersist on and forks low.

## Tests

`sh tests/run.sh` runs the role against `tests/fake-hardn`, never hardn. It needs `ansible-playbook` on PATH.
