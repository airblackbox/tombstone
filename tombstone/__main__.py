"""Allow `python -m tombstone ...` as an alias for the `tombstone` command."""
import sys

from .cli import main

sys.exit(main())
