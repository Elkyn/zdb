"""Provision and delete one purpose-built network and one disposable VM."""

import json
import os
import re
import time

from guest_link import keypair
from inventory import cloud, encode, timestamp


class Resources:
    def __init__(self, project, zone, prefix, work, before):
        if not re.fullmatch("hemefox-bench-[a-z0-9-]{10,16}", prefix):
            raise ValueError("A unique hemefox-bench- prefix is required")
        if before["project"] != project or prefix.encode() in encode(before["items"]):
            raise ValueError("The pre-run inventory does not match or the prefix is already in use")
        self.project = project
        self.zone = zone
        self.region = zone.rsplit("-", 1)[0]
        self.prefix = prefix
        self.vm = prefix + "-vm"
        self.work = work
        self.pending = []
        self.trace = []
        self.marker = "Temporary benchmark " + prefix + " " + os.urandom(8).hex()
        self.facts = {}

    def log(self, verb, kind, name, **extra):
        event = dict(utc=timestamp(), action=verb, kind=kind, name=name, **extra)
        print(event, flush=True)
        self.trace.append(event)
        with (self.work / "operations.jsonl").open("a") as handle:
            handle.write(json.dumps(event, sort_keys=True) + "\n")

    def describe(self, kind, name, scope):
        r = cloud(self.project, "compute", *kind.split(), "describe", name, *scope, "--format=json", check=False)
        if not r.returncode:
            return json.loads(r.stdout)
        if "was not found" in r.stderr or "NOT_FOUND" in r.stderr:
            return None
        raise RuntimeError(r.stderr)

    def add(self, kind, name, scope, *flags):
        if not name.startswith(self.prefix + "-"):
            raise ValueError("Unexpected resource name")
        record = dict(kind=kind, name=name, scope=scope)
        self.pending.append(record)
        result = cloud(self.project, "compute", *kind.split(), "create", name, *scope,
                       "--description=" + self.marker, *flags, "--format=none", check=False)
        if result.returncode:
            raise RuntimeError(result.stderr)
        data = self.describe(kind, name, scope)
        if not data or data["description"] != self.marker:
            raise RuntimeError("Unexpected resource after creation")
        record["id"] = data["id"]
        self.log("created", kind, name, id=data["id"])
        return data

    def provision(self):
        subnet = self.prefix + "-subnet"
        vpc = self.prefix + "-net"
        guest_keys = keypair(self.work)
        self.add("networks", vpc, [], "--subnet-mode=custom", "--bgp-routing-mode=regional")
        self.add("networks subnets", subnet, ["--region=" + self.region], "--network=" + vpc, "--range=10.162.0.0/28")
        self.add("firewall-rules", self.prefix + "-iap", [], "--network=" + vpc, "--direction=INGRESS",
                 "--action=ALLOW", "--rules=tcp:22", "--source-ranges=35.235.240.0/20", "--target-tags=" + self.vm)
        local = ["--zone=" + self.zone]
        data = self.add("instances", self.vm, local,
                        "--machine-type=n2-standard-4", "--network=" + vpc, "--subnet=" + subnet,
                        "--tags=" + self.vm, "--no-service-account", "--no-scopes",
                        "--metadata=block-project-ssh-keys=TRUE", "--metadata-from-file=ssh-keys=" + str(guest_keys),
                        "--image-project=debian-cloud", "--image-family=debian-12",
                        "--boot-disk-size=50GB", "--boot-disk-type=pd-ssd", "--boot-disk-auto-delete",
                        "--max-run-duration=2h", "--instance-termination-action=DELETE")
        disk = data["disks"][0]
        if len(data["disks"]) != 1 or not disk["autoDelete"] or not disk["source"].endswith("/" + self.vm):
            raise RuntimeError("Expected exactly one auto-deleted boot disk")
        storage = self.describe("disks", self.vm, local)
        self.facts = {
            "zone": self.zone, "machine_type": data["machineType"].split("/")[-1],
            "cpu_platform": data.get("cpuPlatform"), "image": storage["sourceImage"].split("/")[-1],
            "disk_gib": int(storage["sizeGb"]), "disk_type": storage["type"].split("/")[-1],
            "auto_delete": disk["autoDelete"], "service_accounts": len(data.get("serviceAccounts", [])),
            "disk_id": storage["id"], "vm_id": data["id"],
        }
        if self.facts["service_accounts"] or self.facts["disk_type"] != "pd-ssd":
            raise RuntimeError("Unexpected guest configuration")
        self.log("attached", "disks", self.vm, id=storage["id"])
        (self.work / "guest-facts.json").write_text(json.dumps(self.facts, indent=2))

    def remove(self, item):
        kind, name, scope = item["kind"], item["name"], item["scope"]
        data = self.describe(kind, name, scope)
        if data is not None:
            if data.get("description") != self.marker or item.get("id", data["id"]) != data["id"]:
                raise RuntimeError("Refusing to remove an unrelated resource")
            r = cloud(self.project, "compute", *kind.split(), "delete", name, *scope, "--format=none", check=False)
            if r.returncode:
                raise RuntimeError(r.stderr)
            if self.describe(kind, name, scope) is not None:
                raise RuntimeError("Resource still present after delete")
        self.log("absent", kind, name)
        if kind == "instances":
            disk = self.describe("disks", self.vm, scope)
            if disk is not None:
                if self.facts.get("disk_id") != disk["id"] or disk.get("users"):
                    raise RuntimeError("Cannot confirm ownership of remaining disk")
                cloud(self.project, "compute", "disks", "delete", self.vm, *scope)
                if self.describe("disks", self.vm, scope) is not None:
                    raise RuntimeError("Disk still present after delete")
            self.log("absent", "disks", self.vm)

    def cleanup(self):
        errors = []
        for item in reversed(self.pending):
            for attempt in range(4):
                try:
                    self.remove(item)
                    break
                except Exception as e:
                    if attempt < 3:
                        time.sleep(5 * (attempt + 1))
                    else:
                        errors.append(str(e))
        for name in ("guest-key", "guest-key.pub", "instance-keys", "known_hosts", "known_hosts.old"):
            (self.work / name).unlink(missing_ok=True)
        if errors:
            raise RuntimeError("\n".join(errors))
