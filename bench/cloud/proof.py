#!/usr/bin/env python3
"""Produce a public audit of a benchmark VM without disclosing unrelated resources."""

import hashlib
import json
from pathlib import Path
import sys

from inventory import difference, identity


def read(directory, name):
    return json.loads((directory / (name + ".json")).read_text())


def report(work):
    prefix = work.name
    before, during, after = [read(work, name) for name in ("before", "during", "after")]
    delta = difference(before, after, prefix)
    if not delta["equal"] or delta["prefix_matches_before"] or delta["prefix_matches_after"]:
        raise RuntimeError("Inventory changes remain after teardown")
    if delta != read(work, "diff"):
        raise RuntimeError("Recorded diff differs from the snapshots")
    if not before["finished"] <= during["started"] < during["finished"] <= after["started"]:
        raise RuntimeError("Inconsistent measurement times")
    events = [json.loads(row) for row in (work / "operations.jsonl").read_text().splitlines()]
    additions = []
    for kind, rows in during["items"].items():
        base = before["items"][kind]
        delta["kinds"][kind]["during"] = identity(rows)
        if rows == base:
            continue
        if not isinstance(rows, list) or not all(rec in rows for rec in base):
            raise RuntimeError("Existing resource changed during run: " + kind)
        for item in rows:
            if item in base:
                continue
            if not item["name"].startswith(prefix + "-"):
                raise RuntimeError("Unexpected addition: " + kind)
            created = [x for x in events if x["action"] in ("created", "attached") and x["id"] == item["id"]]
            if len(created) != 1 or created[0]["name"] != item["name"]:
                raise RuntimeError("Resource identity mismatch")
            deleted = next(x for x in events if x["kind"] == created[0]["kind"] and x["action"] == "absent")
            additions.append({"kind": kind, "name": item["name"], "id": item["id"],
                              "observed_utc": created[0]["utc"], "verified_absent_utc": deleted["utc"]})
    expected = ["disks", "firewalls", "instances", "networks", "subnets"]
    if sorted(item["kind"] for item in additions) != expected:
        raise RuntimeError("Unexpected set of new resources")
    delta["temporary_resources"] = additions
    delta["during_utc"] = [during["started"], during["finished"]]
    facts = read(work, "guest-facts")
    if read(work, "routes-after"):
        raise RuntimeError("Temporary network routes remain")
    if any((work / name).exists() for name in ("guest-key", "guest-key.pub", "instance-keys", "known_hosts")):
        raise RuntimeError("Local temporary SSH material remains")
    return {
        "format": 1, "source": (work / "source").read_text().strip(), "vm": facts, "inventory": delta,
        "guest_sha256": (hashlib.sha256((work / "guest.json").read_bytes()).hexdigest()
                         if (work / "guest.json").exists() else None),
        "routes_during": sorted(item["id"] for item in read(work, "routes-during")),
        "routes_after": sorted(item["id"] for item in read(work, "routes-after")),
        "archive_sha256": {k: hashlib.sha256((work / (k + ".tgz")).read_bytes()).hexdigest()
                           for k in ("hemefox", "reference")},
    }


if __name__ == "__main__":
    print(json.dumps(report(Path(sys.argv[1]).resolve()), indent=2))
