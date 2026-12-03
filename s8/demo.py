"""Write synthetic AISOC desktop demo records to a newly created directory."""

import argparse
import os
from pathlib import Path

from tests._s7_fixtures import create_full_fixture, create_legacy_case


def create_demo(directory):
    original = Path.cwd()
    directory = directory.absolute()
    directory.mkdir(parents=True, exist_ok=False)
    try:
        os.chdir(directory)
        case_id = create_full_fixture()
        create_legacy_case()
        return case_id
    finally:
        os.chdir(original)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    print(create_demo(args.directory))


if __name__ == "__main__":
    main()
