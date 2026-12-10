import importlib.metadata
import importlib.util
from pathlib import Path


def test_version_falls_back_without_installed_distribution_metadata(monkeypatch):
    def missing_distribution(name):
        assert name == "airhandshake"
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", missing_distribution)
    path = Path(__file__).parents[1] / "airhandshake" / "__init__.py"
    spec = importlib.util.spec_from_file_location("airhandshake_source_checkout", path)
    assert spec is not None and spec.loader is not None
    package = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(package)
    assert package.__version__ == "0+unknown"
