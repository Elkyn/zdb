"""Compare resource identities without publishing resource names or account addresses."""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
from concurrent.futures import ThreadPoolExecutor

KINDS = {
    "services": ("services list --enabled", "config.name"),
    "instances": ("compute instances list", "id,name,zone,machineType,status"),
    "disks": ("compute disks list", "id,name,zone,region,type,sizeGb"),
    "networks": ("compute networks list", "id,name,autoCreateSubnetworks"),
    "subnets": ("compute networks subnets list", "id,name,region,network"),
    "firewalls": ("compute firewall-rules list", "id,name,network,direction,disabled"),
    "addresses": ("compute addresses list", "id,name,region"),
    "routers": ("compute routers list", "id,name,network,region"),
    "snapshots": ("compute snapshots list", "id,name"),
    "images": ("compute images list --no-standard-images", "id,name"),
    "forwarding": ("compute forwarding-rules list", "id,name,region"),
    "templates": ("compute instance-templates list", "id,name,region"),
    "groups": ("compute instance-groups list", "id,name,region,zone"),
    "buckets": ("storage buckets list", "name,location"),
    "service_accounts": ("iam service-accounts list", "uniqueId,email"),
    "firestore": ("firestore databases list", "name,uid,locationId,type"),
}
REQUIRES = {
    "firestore": "firestore.googleapis.com",
    "service_accounts": "iam.googleapis.com",
    "buckets": "storage.googleapis.com",
}


def timestamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def digest(obj):
    return hashlib.sha256(encode(obj)).hexdigest()


def cloud(project, *args, check=True):
    return subprocess.run(["gcloud", *args, "--project=" + project, "--quiet"],
                          env=dict(os.environ, CLOUDSDK_CORE_DISABLE_PROMPTS="1",
                                   CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK="1",
                                   CLOUDSDK_CORE_DISABLE_USAGE_REPORTING="1",
                                   CLOUDSDK_CORE_DISABLE_FILE_LOGGING="1"),
                          check=check, text=True, capture_output=True)


def snapshot(project, output):
    started = timestamp()

    def read(kind):
        name, fields = KINDS[kind]
        api = REQUIRES.get(kind)
        if api and api not in services:
            return {"status": "SERVICE_DISABLED", "service": api}
        args = name.split() + ["--format=json(" + fields + ")"]
        r = cloud(project, *args, check=False)
        if r.returncode:
            raise SystemExit(kind + "\n" + r.stderr)
        return sorted(json.loads(r.stdout), key=encode)

    enabled = read("services")
    services = {v["config"]["name"] for v in enabled}
    items = {"services": enabled}
    with ThreadPoolExecutor(3) as pool:
        keys = [k for k in KINDS if k != "services"]
        items.update(zip(keys, pool.map(read, keys)))
    # Never prompt for API activation. RTDB is only queried in a
    # dedicated Firebase project, never in the VM fallback project.
    result = {"project": project, "started": started, "finished": timestamp(),
              "rtdb_api_enabled": "firebasedatabase.googleapis.com" in services, "items": items}
    output.parent.mkdir(exist_ok=True, parents=True)
    with output.open("x") as f:
        json.dump(result, f, sort_keys=True, indent=2)
        f.write("\n")
    return result


def record_routes(project, prefix, output):
    result = cloud(project, "compute", "routes", "list", "--filter=network~'/" + prefix + "-net$'",
                   "--format=json(name,id,network,destRange)")
    output.write_text(json.dumps(json.loads(result.stdout), sort_keys=True, indent=2) + "\n")


def identity(row):
    return {"count": len(row), "sha256": digest(row)} if isinstance(row, list) else row


def difference(before, after, prefix):
    assert before["project"] == after["project"]
    assert before["finished"] <= after["started"]
    assert before["items"].keys() == after["items"].keys() == KINDS.keys()
    kinds = {}
    for kind, left in before["items"].items():
        right = after["items"][kind]
        a = set(map(digest, left)) if isinstance(left, list) else {digest(left)}
        b = set(map(digest, right)) if isinstance(right, list) else {digest(right)}
        kinds[kind] = {"before": identity(left), "after": identity(right),
                       "added": sorted(b - a), "removed": sorted(a - b)}
    return {
        "before_utc": [before["started"], before["finished"]],
        "after_utc": [after["started"], after["finished"]],
        "prefix": prefix,
        "rtdb_api_enabled": [before["rtdb_api_enabled"], after["rtdb_api_enabled"]],
        "kinds": kinds, "equal": before["items"] == after["items"],
        "prefix_matches_before": encode(before["items"]).count(prefix.encode()),
        "prefix_matches_after": encode(after["items"]).count(prefix.encode()),
    }


def main():
    p = argparse.ArgumentParser()
    commands = p.add_subparsers(required=True, dest="cmd")
    s = commands.add_parser("snapshot")
    s.add_argument("project")
    s.add_argument("output", type=Path)
    d = commands.add_parser("diff")
    d.add_argument("prefix")
    d.add_argument("before", type=Path)
    d.add_argument("after", type=Path)
    args = p.parse_args()
    if args.cmd == "snapshot":
        result = snapshot(args.project, args.output)
        print(json.dumps({k: identity(v) for k, v in result["items"].items()}, indent=2))
    else:
        diff = difference(json.loads(args.before.read_text()), json.loads(args.after.read_text()), args.prefix)
        print(json.dumps(diff, indent=2))
        if not diff["equal"] or diff["prefix_matches_before"] or diff["prefix_matches_after"]:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
