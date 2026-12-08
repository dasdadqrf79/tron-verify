"""Portable executable: double click opens the app; CLI arguments stay available."""

import sys

from tronverify.cli import main

raise SystemExit(main(sys.argv[1:] or ["serve", "--open"]))
