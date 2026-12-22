# Backup

The main menu's Backup (7) shows and changes `enableBackups` and `backupPath`, and restores the files of a past change.

## The screen

- **Showing it writes nothing.** With backups on, it used to write a test file to the backup path each time.
- **Verify Directory writes nothing.** It checks that only root can change the path.
- **Some paths are refused** as you type them: a relative path, or one under a directory others can change, such as `/tmp`.
- **Each change is shown first.** Confirm it, and only that setting is saved, in the file `hardn` loaded. Without a loaded file, nothing can be saved.
- **A path change backs up under the new path**, as does every change after it.
- **Backups off still keeps what a rollback needs.** Changes from the Backup screen still copy the files they change to the backup path.
- **Backup Runs lists the backups in the path in use**, newest first, each with what it changed. Choose one to see its files or restore them.

## Restoring a run

A run holds the files a change was about to write, as they were before it. Restore files puts them back.

- **It goes like any change.** You see each file's difference first, then confirm. If a step fails, everything is rolled back.
- **It can be undone.** The files it replaces are backed up first, in a run of their own: restore that one.
- **Later changes go too.** A later change to the same file is undone with it, and the review says how many there are.
- **`hardn.yml` gets back only the settings that change set.** Settings saved later, or edited by hand, stay.
- **Services read the files again.** sshd is reloaded, the time and syslog services restarted, and kernel settings set at once. sshd, `sudo`, `doas` and rsyslog check their files before they are used.
- **What could lock you out waits for `sudo hardn confirm`:** SSH settings, admin rights taken away, and removing your own key or a user's last one. It is refused where the same change from its own screen would be, such as when no admin could log in afterwards.
- **Files that are someone else's now stay.** It is refused where a file of your own is where the backup's would go.

A run holds files, not the commands a change ran, so some things stay as they are:

| Not restored | Why | Instead |
|---|---|---|
| Firewall | its rules aren't in a run | `3) Firewall` |
| Auto Updates | its packages and services aren't in a run | `5) Auto Updates` |
| the SSH port and listen address | the firewall has to change with them | `2) SSH` first, then restore the run |
| other lines of `00-hardn.conf`, such as `DenyUsers` or a `Match` block | nothing checks who they would let in | change them in the file first, then restore the run |
| installed packages, accounts | they aren't files hardn backs up | remove them by hand |

Nothing deletes old runs: remove a run's directory under `backupPath` by hand.

## yml

```yaml
enableBackups: true                 # Backup files before modifying them
backupPath: "/var/backups/hardn"    # Path to store backups
```
