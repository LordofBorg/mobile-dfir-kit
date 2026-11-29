"""Module execution entrypoint for `python -m mobile_dfir_kit`."""

import sys
from mobile_dfir_kit.cli import main

if __name__ == "__main__":
    sys.exit(main())
