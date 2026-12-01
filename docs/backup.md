# Backup

The main menu's Backup (7) shows and changes `enableBackups` and `backupPath`.

## The screen

- **Showing it writes nothing.** With backups on, it used to write a test file to the backup path each time.
- **Verify Directory writes nothing.** It checks that only root can change the path.
- **Some paths are refused** as you type them: a relative path, or one under a directory others can change, such as `/tmp`.
- **Each change is shown first.** Confirm it, and only that setting is saved, in the file `hardn` loaded. Without a loaded file, nothing can be saved.
- **A path change backs up under the new path**, as does every change after it.
- **Backups off still keeps what a rollback needs.** Changes from the DNS and Backup screens and `-g` still copy the files they change to the backup path.
- **Backup Runs lists the backups in the path in use**, newest first. It only reads.

## yml

```yaml
enableBackups: true                 # Backup files before modifying them
backupPath: "/var/backups/hardn"    # Path to store backups
```
