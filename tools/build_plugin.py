#!/usr/bin/env python3
"""Build dist/<name>-<version>.plugin: the zip that Cowork's "Upload plugin" accepts.

Only ships what the plugin needs: .claude-plugin/, skills/, README.md and LICENSE.
"""
import argparse
import json
import os
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INCLUDE = [".claude-plugin", "skills", "README.md", "LICENSE"]
SKIP = {"__pycache__", ".DS_Store"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=os.path.join(ROOT, "dist"), help="output folder (default: dist/)")
    args = parser.parse_args()

    with open(os.path.join(ROOT, ".claude-plugin", "plugin.json"), encoding="utf-8") as handle:
        manifest = json.load(handle)
    with open(os.path.join(ROOT, ".claude-plugin", "marketplace.json"), encoding="utf-8") as handle:
        market = json.load(handle)
    listed = {p["name"]: p.get("version") for p in market["plugins"]}
    if listed.get(manifest["name"]) != manifest["version"]:
        raise SystemExit(f"version mismatch: plugin.json {manifest['version']} vs marketplace.json {listed}")

    os.makedirs(args.out, exist_ok=True)
    target = os.path.join(args.out, f"{manifest['name']}-{manifest['version']}.plugin")
    count = 0
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for item in INCLUDE:
            path = os.path.join(ROOT, item)
            if os.path.isfile(path):
                archive.write(path, item)
                count += 1
                continue
            for current, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs if d not in SKIP)
                for name in sorted(names):
                    if name in SKIP:
                        continue
                    full = os.path.join(current, name)
                    archive.write(full, os.path.relpath(full, ROOT).replace(os.sep, "/"))
                    count += 1
    print(f"{target} ({count} files)")


if __name__ == "__main__":
    main()
