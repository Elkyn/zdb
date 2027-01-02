#!/usr/bin/env python3
"""Run the VM-only comparison with an isolated VPC and remove the entire setup."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess

from guest_link import archives, collect, connect, run_guest
from inventory import difference, record_routes, snapshot
from resources import Resources


def benchmark(project, zone, prefix, work, reference_repo):
    work.mkdir(parents=True, exist_ok=False, mode=0o700)
    source = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if subprocess.check_output(["git", "status", "--porcelain"]):
        raise ValueError("Build from a clean working tree")
    archives(work, source, reference_repo)
    (work / "source").write_text(source + "\n")
    before = snapshot(project, work / "before.json")
    resources = Resources(project, zone, prefix, work, before)

    def interrupt(*_):
        raise KeyboardInterrupt()

    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    try:
        resources.provision()
        snapshot(project, work / "during.json")
        record_routes(project, prefix, work / "routes-during.json")
        try:
            connect(project, zone, resources.vm, work, lambda ssh: run_guest(ssh, work, resources.vm))
        except subprocess.CalledProcessError as error:
            if error.returncode != 255:
                raise
            # Rejoin the running guest if a long-lived connection closed.
            connect(project, zone, resources.vm, work, lambda ssh: collect(ssh, work))
        sha = hashlib.sha256((work / "guest.json").read_bytes()).hexdigest()
        if sha + "  build/guest.json" not in (work / "guest.log").read_text():
            raise ValueError("Guest report digest mismatch")
        subprocess.run(["node", "bench/cloud/vm.mjs", "--verify", str(work / "guest.json")], check=True)
    finally:
        try:
            resources.cleanup()
        finally:
            after = snapshot(project, work / "after.json")
            record_routes(project, prefix, work / "routes-after.json")
            diff = difference(before, after, prefix)
            (work / "diff.json").write_text(json.dumps(diff, indent=2) + "\n")
            print("Identical inventories:", diff["equal"], "remaining prefix matches:", diff["prefix_matches_after"], flush=True)
            if not diff["equal"] or diff["prefix_matches_after"] or json.loads((work / "routes-after.json").read_text()):
                raise RuntimeError("Review inventory changes at " + str(work / "diff.json"))


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser()
    p.add_argument("--project", required=True)
    p.add_argument("--reference", type=Path, default=Path.cwd())
    p.add_argument("--zone", default="us-central1-a")
    p.add_argument("--prefix", default="hemefox-bench-" + secrets.token_hex(7))
    args = p.parse_args()
    if not re.fullmatch("hemefox-bench-[a-z0-9-]{10,16}", args.prefix):
        p.error("Use a new hemefox-bench- prefix with a 10 to 16 character suffix")
    work = Path.cwd() / ".work" / args.prefix
    print("Private run directory:", work, flush=True)
    benchmark(args.project, args.zone, args.prefix, work, args.reference)


if __name__ == "__main__":
    main()
