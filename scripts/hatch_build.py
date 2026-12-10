"""Include the prebuilt local workbench in AirHandshake distributions."""

from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version, build_data):
        if version == "editable":
            return

        frontend = Path(self.root) / "apps" / "web" / "dist"
        if not (frontend / "index.html").is_file() or not (frontend / "assets").is_dir():
            if self.target_name == "wheel":
                raise RuntimeError(
                    "AirHandshake's local workbench has not been built. "
                    "Run 'npm ci --prefix apps/web' and 'npm run build:local --prefix apps/web', "
                    "then retry."
                )
            return

        destination = "airhandshake/web" if self.target_name == "wheel" else "apps/web/dist"
        build_data["force_include"][str(frontend)] = destination
