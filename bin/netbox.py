"""Splunk modular input entry point for TA-netbox.

Splunk Cloud invokes this script with its own Python interpreter. Do not add a
shebang that selects a custom interpreter.
"""

from __future__ import annotations

import os
import sys
from typing import List

BIN_DIR = os.path.dirname(os.path.abspath(__file__))
if BIN_DIR not in sys.path:
    sys.path.insert(0, BIN_DIR)

from netbox_ta.modular import print_scheme, run, validate_arguments  # noqa: E402


def main(argv: List[str]) -> int:
    if len(argv) > 1 and argv[1] == "--scheme":
        print_scheme()
        return 0
    if len(argv) > 1 and argv[1] == "--validate-arguments":
        try:
            validate_arguments()
        except Exception as exc:
            sys.stderr.write(str(exc))
            return 1
        return 0
    run()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
