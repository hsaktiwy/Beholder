# monitore

See what is happening on a Linux machine where you are **not** root. Terminal view and web page,
plain Python 3.8+, no `pip`, no `sudo`, nothing to compile, no outgoing connection.

## Start

Copy this folder anywhere (home, USB stick, git), then:

```sh
python3 monitor.py              # terminal view (like htop, with more tabs)
python3 monitor.py web          # web page: open the link it prints
python3 monitor.py tui --web    # both at once
```

Press `?` in the terminal view for the keys.

| Command | What it does |
|---|---|
| `report` (`--json`) | print everything once |
| `doctor` | which features work on this machine, and why the others do not |
| `access` / `access /some/path` | what you may read, write, run - and what blocks you |
| `watch add file ~/project` | raise an alert when that file or folder changes |
| `watch add proc firefox` | raise an alert when it starts, stops or opens a connection |
| `snapshot before-exam` | save the full state of the machine |
| `snapshots`, `show last` | list and read snapshots |
| `diff last` / `diff OLD NEW` | what changed since a snapshot, or between two |
| `mute KEY` (`--remove`) | hide one alert for good |

## What it looks at

- **System**: CPU per core, RAM, swap, load, pressure, disk and network speed, temperatures, USB devices, kernel modules.
- **Processes**: owner, pid, parents, command, open files, sockets, CPU/RAM. Starts and stops are logged.
- **Network**: every socket with its owner, traffic per TCP connection, interfaces, gateway, DNS, neighbours.
- **Filesystems**: usage, and what is unusual (network disks, iSCSI/Ceph, overlays, bind mounts, RAM disks). A dead network share cannot freeze the tool.
- **Software**: commands not installed by the package manager (apt, rpm, pacman, apk), `/opt`, snap, flatpak, brew, pip, SUID programs, services.
- **Access**: your groups, abilities, limits, readable and writable places, kernel protections.

## Alerts

Always watched: shell startup files, `authorized_keys`, cron, autostart, systemd units, `/etc/passwd`, `/etc/sudoers`...
Their fingerprints are kept between runs, so changes made while the tool was off are reported too.

Also flagged: programs running from `/tmp` or deleted from disk, fake kernel threads, shells driven from the network,
new listening ports, new logins, USB devices or mounts, gateway address change, full disks, new SUID files,
file dates that look forged. **An alert is a hint to go and look, not a proof.**

Critical alerts save a snapshot automatically (at most one per 5 minutes, the last 20 are kept). Each snapshot
includes the minutes before it: history, busiest processes, process starts/stops.

## What it cannot do without root

`doctor` tells you for your machine. In general: the exact process behind another user's socket, other users' open
files, packet contents, who modified a file, and anything that appears and disappears between two samples (2 s for
processes and your watched files, 4 s for sockets, 30 s for the built-in watch list). It never calls `sudo`, because
failed attempts are reported to the administrators.

## Privacy

- Other accounts on the same computer can reach `127.0.0.1`, so the web page needs the random key contained in
  the printed link. Do not share that link. A new one is made at each start.
- To look from another computer use `ssh -L 8765:127.0.0.1:8765 machine`. `--host 0.0.0.0` works but is not encrypted.
- Settings are in `~/.config/monitore`, data in `~/.local/state/monitore`, readable only by you. Use `--data-dir DIR`
  (before the command) to put them elsewhere. Obvious passwords in command lines are hidden, but snapshots still
  describe the machine: think before sharing one.

## Settings

`~/.config/monitore/config.json`, created at the first change and re-read live: `interval`, `cpu_alert`, `mem_alert`,
`disk_alert` (percent), `notify`, `auto_snapshot`, `theme` (ocean, violet, matrix, blue, mono), `watch_files`,
`watch_procs`, `muted`.

## Code

`collect.py` live data · `scan.py` slow scans and permissions · `watch.py` file fingerprints · `detect.py` alert rules ·
`snapshot.py` · `engine.py` scheduling · `views.py`, `tui.py`, `web.py`, `index.html` display.
To add a feature, give `caps.attempt("name", [(method, function), ...])` the ways to get it, best first.

Tests: `python3 -m unittest discover -s tests`

## License

Copyright (c) 2027 hsaktiwy. All rights reserved. This is not open source: no use, copy, change or
redistribution without written permission. See [LICENSE](LICENSE).
