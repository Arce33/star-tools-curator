#!/usr/bin/env python3
"""Shallow-clone a GitHub repo for static review without running anything from it.

  safe_clone.py OWNER/REPO --dest NEW_EMPTY_DIR [--max-mb 300]

- refuses repos whose GitHub size is above --max-mb (read key files through the API instead)
- --depth 1, no tags, no submodules, git LFS skipped, git hooks disabled, symlinks as plain files
- sparse checkout that leaves out binaries (images, video, archives, fonts, executables, models)
Prints a JSON summary with the commit that was checked out.
"""
import argparse
import json
import os
import subprocess
import sys

BINARY_EXTENSIONS = (
    "png jpg jpeg gif webp ico bmp tiff psd mp4 mov webm mkv avi mp3 wav ogg flac "
    "ttf otf woff woff2 eot pdf zip tar gz tgz bz2 xz 7z rar jar war exe dll so dylib "
    "bin node wasm pyc whl onnx pt pth safetensors gguf ckpt parquet sqlite db apk ipa dmg iso"
).split()


def run(args, cwd=None, env=None):
    proc = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8")
    if proc.returncode != 0:
        sys.exit(f"failed: {' '.join(args)}\n{proc.stderr.strip()}")
    return proc.stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("repo", help="OWNER/REPO")
    parser.add_argument("--dest", required=True, help="new or empty directory outside any project")
    parser.add_argument("--max-mb", type=int, default=300, help="refuse repos larger than this on GitHub")
    args = parser.parse_args()

    size_kb = int(run(["gh", "api", f"repos/{args.repo}", "--jq", ".size"]) or 0)
    if size_kb > args.max_mb * 1024:
        sys.exit(f"{args.repo} is {size_kb // 1024} MB on GitHub (limit {args.max_mb} MB). "
                 "Read its manifests through `gh api repos/<repo>/contents/<path>` instead.")

    dest = os.path.abspath(args.dest)
    if os.path.exists(dest) and os.listdir(dest):
        sys.exit(f"{dest} is not empty; use a new directory")
    os.makedirs(dest, exist_ok=True)

    env = dict(os.environ, GIT_LFS_SKIP_SMUDGE="1", GIT_TERMINAL_PROMPT="0")
    safe = ["-c", f"core.hooksPath={os.devnull}", "-c", "core.symlinks=false", "-c", "protocol.file.allow=never"]
    run(["git", *safe, "clone", "--quiet", "--depth", "1", "--filter=blob:limit=200k", "--no-checkout",
         "--no-tags", "--no-recurse-submodules", f"https://github.com/{args.repo}.git", dest], env=env)
    patterns = ["/*"] + [f"!*.{ext}" for ext in BINARY_EXTENSIONS]
    run(["git", "sparse-checkout", "set", "--no-cone", *patterns], cwd=dest, env=env)
    run(["git", *safe, "checkout", "--quiet"], cwd=dest, env=env)

    files, total = 0, 0
    for root, dirs, names in os.walk(dest):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in names:
            files += 1
            total += os.path.getsize(os.path.join(root, name))
    summary = {
        "repo": args.repo,
        "dest": dest,
        "head_sha": run(["git", "rev-parse", "HEAD"], cwd=dest),
        "files": files,
        "mb": round(total / 1048576, 1),
        "skipped": "binaries by extension, LFS objects, submodules, tags, history",
    }
    json.dump(summary, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
