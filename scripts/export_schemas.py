"""Export the local API and public report contracts for development."""

import argparse
import json
from pathlib import Path

from airhandshake.api import create_app
from airhandshake.reports import PublicLearningReport


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Directory for the two JSON schema files")
    args = parser.parse_args()
    args.directory.mkdir(parents=True, exist_ok=True)

    schemas = {
        "openapi.json": create_app().openapi(),
        "local-learning-report.schema.json": PublicLearningReport.model_json_schema(),
    }
    for filename, schema in schemas.items():
        path = args.directory / filename
        path.write_text(json.dumps(schema, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
