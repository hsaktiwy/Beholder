"""User settings and on-disk locations."""
import json
import os

from .util import private_dir, read_json, write_private

DEFAULTS = {
    "interval": 2.0,            # seconds between fast samples
    "theme": "ocean",           # terminal theme
    "notify": True,             # desktop notification / terminal bell
    "auto_snapshot": True,      # snapshot by itself on a critical alert
    "cpu_alert": 90,            # % of one core, sustained, for one process
    "mem_alert": 90,            # % of RAM used
    "disk_alert": 90,           # % of a filesystem used
    "watch_files": [],
    "watch_procs": [],
    "muted": [],                # alert keys the user never wants to see again
}
LIMITS = {"interval": (0.5, 60), "cpu_alert": (5, 10000), "mem_alert": (5, 100), "disk_alert": (5, 100)}


class Config:
    def __init__(self, base=None):
        home, uid = os.path.expanduser("~"), os.getuid()
        cfg = os.environ.get("XDG_CONFIG_HOME") or home + "/.config"
        state = os.environ.get("XDG_STATE_HOME") or home + "/.local/state"
        tmp = "/tmp/monitore-%d" % uid
        self.config_dir = private_dir([base + "/config"] if base else [cfg + "/monitore", tmp + "-config"])
        self.state_dir = private_dir([base + "/state"] if base else [state + "/monitore", tmp + "-state"])
        self.snap_dir = private_dir([self.state_dir + "/snapshots"])
        self.path = self.config_dir + "/config.json"
        self.data, self._sig = {}, None
        self.reload()

    def _stat(self):
        try:
            st = os.stat(self.path)
            return st.st_mtime_ns, st.st_ino
        except OSError:
            return None

    def reload(self):
        """Re-read if the file changed (e.g. `monitor.py watch add` in another terminal)."""
        sig = self._stat()
        if self.data and sig == self._sig:
            return False
        raw, d = read_json(self.path, {}), dict(DEFAULTS)
        for k, v in DEFAULTS.items():
            got = raw.get(k, v)
            if k in LIMITS:
                if isinstance(got, (int, float)) and not isinstance(got, bool):
                    d[k] = min(max(got, LIMITS[k][0]), LIMITS[k][1])
            elif isinstance(v, list):
                d[k] = [x for x in got if isinstance(x, str)] if isinstance(got, list) else []
            elif isinstance(got, type(v)):
                d[k] = got
        self.data, self._sig = d, sig
        return True

    def __getitem__(self, k):
        return self.data[k]

    def update(self, **kw):
        self.reload()
        self.data = dict(self.data, **kw)
        write_private(self.path, json.dumps(self.data, indent=2))
        self._sig = self._stat()

    def add(self, key, value):
        self.reload()
        if value not in self.data[key]:
            self.update(**{key: self.data[key] + [value]})

    def remove(self, key, value):
        self.reload()
        if value not in self.data[key]:
            return False
        self.update(**{key: [x for x in self.data[key] if x != value]})
        return True
