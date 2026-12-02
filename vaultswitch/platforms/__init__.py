"""Platform management, Steam VDF parser, and encrypted session switching."""

from vaultswitch.platforms.catalog import load_catalog
from vaultswitch.platforms.switcher import PlatformSwitcher, SwitcherError

__all__ = ["PlatformSwitcher", "SwitcherError", "load_catalog"]
