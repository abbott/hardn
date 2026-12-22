# hardn.linux

Ansible runs [hardn](https://github.com/abbott/hardn) on each host, one host and one flag at a time. hardn makes each change: it plans it, backs it up, and rolls it back when a step fails. Ansible picks the hosts and the schedule.

## Install

Releases ship it from v0.12.0. From a release, after downloading `hardn-ansible.tar.gz` from it and [verifying it](https://github.com/abbott/hardn/blob/main/docs/verify.md#the-ansible-collection):

```sh
ansible-galaxy collection install hardn-ansible.tar.gz
```

Or from git, where `<ref>` is a tag or a commit:

```sh
ansible-galaxy collection install git+https://github.com/abbott/hardn.git#/ansible_collections/hardn/linux/,<ref>
```

hardn must already be installed on each host.

## Example

```yaml
- hosts: web
  tasks:
    - name: Create the admin user and set up the firewall
      ansible.builtin.include_role:
        name: hardn.linux.apply
      vars:
        hardn_controls: [user, firewall]
        hardn_username: carol
```

`ansible-playbook --check` shows the plan (`hardn -n`) and applies nothing; `--diff` shows each change's diff.

## The `apply` role

| Option | Default | What it does |
|---|---|---|
| `hardn_controls` | (required) | Any of `user` (`-c`), `firewall` (`-w`), `root_login` (`-d`), `run_all` (`-r`), run in order |
| `hardn_username` | | The user `-c` creates (`-u`). Needed for `user` |
| `hardn_config_path` | | The hardn.yml to read (`-f`) |
| `hardn_bin` | `/usr/local/bin/hardn` | Where hardn is |
| `hardn_become` | `true` | Run hardn as root with `become` |

Each control is one call: `hardn <flag> --dry-run=false --yes --output json`. Nothing to do is ok; applied is changed. Anything else fails the task and stops the host's later controls. `hardn_results[<control>]` holds `rc`, `outcome`, `id`, `risk`, `changes` and `errors` from hardn's report.

## What it refuses

- **`dns`**: "no report from hardn (exit 2): DNS support is off." hardn refuses `-g` and changes nothing.
- **A change that could lock you out** (`PLAN_REFUSED`): "lockout risk: run it on a terminal". Turning root login off, enabling the firewall, and Run All's SSH and firewall rows stay manual: set those up at a terminal first.
- **A Run All row skipped**, or left to the next run: failed, the rows named, never ok.
- **A change waiting for `hardn confirm`**, a rollback, or a plan that moved: failed. Run it again once it is resolved.
- **A report of another `schemaVersion`**: failed, never guessed.

There is no switch to turn these into ok. Ansible's own `ignore_errors` is there to go on.

## The `check` role

`hardn check --output json` compares each host with its saved baseline. It only reads, so it runs under `--check` too.

| Option | Default | What it does |
|---|---|---|
| `hardn_check_accept` | `false` | Save the host as it is now as the baseline (`--accept`). Skipped under `--check` |
| `hardn_bin` | `/usr/local/bin/hardn` | Where hardn is |
| `hardn_become` | `true` | Run hardn as root with `become` |

```yaml
- hosts: web
  tasks:
    - name: Compare each host with its baseline
      ansible.builtin.include_role:
        name: hardn.linux.check
```

No difference is ok; a difference is changed, each one listed. A saved baseline is changed. No baseline fails: save one with `hardn_check_accept: true`. An error, an interrupted run or another `schemaVersion` fails too. `hardn_check` holds `rc`, `outcome`, `differences`, `errors` and `notCompared`, the facts the baseline doesn't hold yet; ok names them.

## The `report` playbook

`hardn.linux.report` runs `hardn status --output json` on each host and writes `<hardn_report_dir>/<host>.json` on the controller: the document as `hardn_status`, the run's time as `hardn_reported_at` (UTC), plus the host's `hardn_results` and `hardn_check` when the same run set them. `hardn_status` holds the host's risk level, each control's state, hardn.yml's values and System Details; with a baseline saved on the host, its differences too. Hosts need hardn v0.13.0 or later.

| Option | Default | What it does |
|---|---|---|
| `hardn_report_dir` | (required) | The directory on the controller. Made `0700` if missing; an existing one keeps its mode. Files are `0600` |
| `hardn_report_hosts` | `all` | The hosts to report on, given with `-e` |
| `hardn_bin` | `/usr/local/bin/hardn` | Where hardn is |
| `hardn_become` | `true` | Run hardn as root with `become`. Without root, what only root can read is Unknown and the risk level counts it: the task says so, and `hardn_status.read.root` is `false` |

Set `hardn_bin` and `hardn_become` in inventory or with `-e`: vars given to `include_role` in an earlier play don't carry over. Daily, from the controller's crontab:

```cron
0 6 * * * ansible-playbook -i /etc/ansible/hosts hardn.linux.report -e hardn_report_dir=/var/lib/hardn-reports
```

To include `hardn_results` and `hardn_check`, import it after the roles, in the same playbook: `ansible.builtin.import_playbook: hardn.linux.report`. A failed hardn run, a hardn with no `status` command, another `schemaVersion` or a host name with `/` fails the host and writes nothing for it. A host that fails keeps its last report, with that report's time. Under `--check` hardn still reads and nothing is written.

## Notes

- Never wrap hardn in a pty, `script`, `-tt` or `expect`: hardn would take it for a terminal.
- Targets need python3 (3.9 to 3.14 were run). On Alpine, install it first.
- Where root is by `doas`, as on Alpine, set `ansible_become_method: community.general.doas`: ansible-core's own methods are sudo, su and runas, so the controller needs the `community.general` collection.
- `--check` writes one line to hardn's audit log for each plan.
- ufw's limit rule may refuse a busy play. Keep ControlPersist on and forks low.

## Tests

`sh tests/run.sh` runs the roles and the playbook against `tests/fake-hardn`, never hardn. It needs `ansible-playbook` on PATH.
