#!/usr/bin/env python3
"""Convenience entry point so ``python main.py CAPTURE.json`` works without the
package invocation. Delegates to the real CLI."""

from __future__ import annotations

import sys

from throughline.cli import main

if __name__ == "__main__":
    sys.exit(main())
