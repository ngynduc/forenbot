---
name: linux-artifacts
description: Find and correlate Linux and Unix host artifacts (auth and system logs, shell history, persistence, packages, file times). Use for any question about a Linux disk image, mounted filesystem or log collection.
---

# Linux artifacts

Follow `dfir-investigation` for method and citation.

## Orient first

- Distribution and version: `etc/os-release`. Host name: `etc/hostname`.
  Time zone: `etc/timezone` or the `etc/localtime` link target.
- Accounts: `etc/passwd`, `etc/shadow` (password change day count),
  `etc/group`, `etc/sudoers` and `etc/sudoers.d/`.
- Logs may be text under `var/log/` or binary journald under
  `var/log/journal/` (read with `journalctl -D <dir> -o json` or
  `python-systemd`). Rotated logs end in `.1`, `.gz`.
- Syslog lines often omit the year and the time zone: infer them from file
  times and rotation order, and say so in the uncertainty.

## Question → first source

| Question | First source | Corroborate with |
| --- | --- | --- |
| Who logged in, from where? | `auth.log` / `secure` (sshd `Accepted`/`Failed`), `wtmp`/`btmp` (`last -f`, `lastb -f`), `lastlog` | journald `_COMM=sshd`, `.ssh/authorized_keys` file times |
| Who ran privileged commands? | `auth.log` sudo lines (`COMMAND=`), auditd `var/log/audit/audit.log` (`ausearch -if`) | shell history, `/root` file times |
| What commands did a user run? | `~/.bash_history`, `~/.zsh_history` (zsh extended format has epochs), `~/.python_history`, `~/.mysql_history` | process accounting (`pacct`), auditd EXECVE |
| What persists across reboot? | crontabs (`etc/crontab`, `etc/cron.*`, `var/spool/cron/`), systemd units (`etc/systemd/system`, `~/.config/systemd/user`), `etc/rc.local`, `etc/profile.d`, shell rc files, `etc/ld.so.preload`, `authorized_keys` | journald unit start messages, file times |
| What was installed? | `var/log/dpkg.log`, `var/log/apt/history.log`, `var/log/yum.log` / `dnf.rpm.log` | package database, binary hashes vs package manifests (`debsums`, `rpm -V` against an offline root) |
| Which web requests hit a service? | web server access and error logs (`var/log/nginx`, `apache2`, `httpd`) | application logs, uploaded files under the web root |
| What files changed? | file MAC(B) times (`stat`, `debugfs -R 'stat <inode>'` for ext4 crtime), `find -newermt` on a copy | log entries naming the path, package logs |
| Containers? | `var/lib/docker/containers/*/config.v2.json`, `*-json.log`, overlay layers | daemon logs in journald |

## Rules of thumb

- `ext4` keeps a creation time (`crtime`) visible through `debugfs` or
  `istat`; `stat` on a mounted copy may not show it.
- Deleted files: `fls -rd` and `icat` on the image; the ext4 journal
  (`jls`/`jcat`) can hold older inode copies.
- A shell history file has no timestamps unless `HISTTIMEFORMAT` was set;
  date its commands from other artifacts, not from line order alone.
- Hidden files and directories (`.`-prefixed, odd Unicode, trailing spaces) and
  binaries in `tmp`, `dev/shm` or `var/tmp` deserve a hash and a `file-triage`
  pass.
