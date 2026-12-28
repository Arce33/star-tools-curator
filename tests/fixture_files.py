"""Sample repos for the tests, stored so that nothing mistakes them for real ones.

Skill directories import every SKILL.md and plugin manifest they find in a repo.
Every file under tests/fixtures/ therefore carries an extra ".fixture" suffix, and
is only given its real name in a temporary copy, just before it is scanned.

To scan one by hand:  python3 tests/fixture_files.py evil-plugin DEST
"""
import os
import shutil
import sys

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
SUFFIX = ".fixture"


def materialize(name, parent):
    """Copy the fixture `name` into the folder `parent` with its real file names; return its path."""
    source, target = os.path.join(FIXTURES, name), os.path.join(parent, name)
    if not os.path.isdir(source):
        raise ValueError(f"no such fixture: {name}")
    os.makedirs(target)  # fails if it exists: never mix a fixture with other files
    for folder, _, files in os.walk(source):
        destination = os.path.join(target, os.path.relpath(folder, source))
        os.makedirs(destination, exist_ok=True)
        for file in files:
            if not file.endswith(SUFFIX):
                raise ValueError(f"fixture file without the {SUFFIX} suffix: {os.path.join(folder, file)}")
            shutil.copyfile(os.path.join(folder, file), os.path.join(destination, file[:-len(SUFFIX)]))
    return target


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: fixture_files.py NAME DEST")
    print(materialize(sys.argv[1], sys.argv[2]))
