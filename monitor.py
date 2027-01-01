#!/usr/bin/env python3
"""monitore - know what happens on a Linux machine where you are not root.

Needs nothing but Python 3.8+. Run `python3 monitor.py --help`.
"""
import sys

if sys.version_info < (3, 8):
    sys.exit("monitore needs Python 3.8 or newer, this is %s" % sys.version.split()[0])
if not sys.platform.startswith("linux"):
    sys.exit("monitore reads /proc and only works on Linux")

from monitore.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
