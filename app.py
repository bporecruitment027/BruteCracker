#!/usr/bin/env python3
"""BruteCracker entrypoint.

    python app.py serve            # web UI on http://127.0.0.1:8765
    python app.py crack ...        # CLI (see --help)

Stdlib only — nopip installs required. Python 3.9+.
Authorised pentesting use only.
"""
from brutecracker.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
