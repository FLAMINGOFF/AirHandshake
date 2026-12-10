"""AirHandshake wireless capture analysis."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("airhandshake")
except PackageNotFoundError:
    __version__ = "0+unknown"
