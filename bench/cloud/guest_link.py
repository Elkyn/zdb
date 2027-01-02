"""Stage a build over an IAP tunnel with an instance-only SSH key."""

import os
from pathlib import Path
import socket
import subprocess
import time
from contextlib import contextmanager


def keypair(work):
    key = work / "guest-key"
    subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", str(key), "-C", "benchmark"], check=True)
    metadata = work / "instance-keys"
    metadata.write_text("benchuser:" + key.with_suffix(".pub").read_text())
    return metadata


@contextmanager
def tunnel(project, zone, vm, work):
    with socket.socket() as local:
        local.bind(("127.0.0.1", 0))
        port = local.getsockname()[1]
    cmd = ["gcloud", "compute", "start-iap-tunnel", vm, "22", "--project=" + project,
           "--zone=" + zone, "--local-host-port=127.0.0.1:" + str(port), "--quiet"]
    env = dict(os.environ, CLOUDSDK_CORE_DISABLE_PROMPTS="1", CLOUDSDK_CORE_DISABLE_FILE_LOGGING="1",
               CLOUDSDK_CORE_DISABLE_USAGE_REPORTING="1", CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK="1")
    with (work / "iap.log").open("a") as log:
        process = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            yield port, process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def ssh(work, port, vm, command, **kwargs):
    args = ["ssh", "-F", "/dev/null", "-T", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", "IdentityAgent=none", "-o", "LogLevel=ERROR", "-o", "ServerAliveInterval=20",
            "-o", "ServerAliveCountMax=6", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "HostKeyAlias=" + vm,
            "-o", "UserKnownHostsFile=" + str(work / "known_hosts"), "-i", str(work / "guest-key"),
            "-p", str(port), "benchuser@127.0.0.1", command]
    return subprocess.run(args, **kwargs)


def connect(project, zone, vm, work, operation):
    # The guest can take a few seconds to install the per-instance key.
    for _ in range(10):
        with tunnel(project, zone, vm, work) as (port, proc):
            for _ in range(20):
                if proc.poll() is not None:
                    break
                check = ssh(work, port, vm, "true", capture_output=True)
                if not check.returncode:
                    return operation(lambda cmd, **kwargs: ssh(work, port, vm, cmd, **kwargs))
                time.sleep(2)
        failure = (work / "iap.log").read_text()[-1600:]
        if "PERMISSION_DENIED" in failure or "not authorized" in failure:
            break
        time.sleep(4)
    raise RuntimeError("No IAP connection. See " + str(work / "iap.log"))


def archives(work, source, reference_repo):
    def archive(name, repo, rev, paths):
        subprocess.run(["git", "--no-optional-locks", "-C", str(repo), "archive", "--format=tar.gz",
                        "-o", str(work / (name + ".tgz")), rev, "--", *paths.split()], check=True)
    archive("hemefox", Path.cwd(), source,
            "LICENSE workspace.blood package.lock core core_posix cmd server sim tests ffi bench "
            "sdks/typescript/src sdks/typescript/package.json scripts/build.sh scripts/setup_blood.sh")
    ref = "8d57d98003d3258ef5b1e3b6be8667a2cbb7325b"
    archive("reference", reference_repo, ref, "LICENSE build.zig build.zig.zon core server tests bench ffi")


def run_guest(session, work, vm):
    for name in ("hemefox", "reference"):
        with (work / (name + ".tgz")).open("rb") as src:
            session("mkdir " + name + " && tar -xz -C " + name, stdin=src, check=True)
    # Persist the log on the guest as well, so a broken tunnel does not
    # discard an expensive run. Only one invocation starts the job.
    session("nohup bash -c 'HEMEFOX_GUEST_NAME=" + vm +
            " bash hemefox/bench/cloud/guest.sh >run.log 2>&1; echo $? >done' </dev/null >/dev/null 2>&1 &", check=True)
    return collect(session, work)


def collect(session, work):
    for _ in range(360):
        status = session("if test -s done; then cat done; fi; if test -f run.log; then tail -n 3 run.log >&2; fi",
                         capture_output=True, text=True, check=True)
        print(status.stderr.rstrip(), flush=True)
        if status.stdout.strip():
            with (work / "guest.log").open("wb") as log:
                session("cat run.log", stdout=log, check=True)
            if status.stdout.strip() != "0":
                raise RuntimeError("The guest run failed. See " + str(work / "guest.log"))
            with (work / "guest.json").open("xb") as out:
                session("cat hemefox/build/guest.json", stdout=out, check=True)
            return
        time.sleep(15)
    raise TimeoutError("Guest benchmark did not complete in 90 minutes")
