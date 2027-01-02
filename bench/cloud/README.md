# Compute Engine benchmark

The [results](../../docs/BENCHMARKS.md#google-cloud) measure six engines on one Linux host and two servers over loopback WebSockets. The client runs on the same VM as the service under test. A row describes one engine at a time. The test makes no requests to a managed database.

## Run in a test project

This command creates billable resources. Use a project that allows a custom VPC, a subnet, an ingress rule, one `n2-standard-4` instance, a 50 GiB SSD boot disk and an ephemeral external IPv4 address. The address lets the VM download packages. Ingress permits only SSH from [Identity-Aware Proxy](https://cloud.google.com/iap/docs/using-tcp-forwarding) to the tagged guest. Database listeners stay on loopback.

Install Git, Python 3.9 or later, OpenSSH, Node.js 24 or later and the Google Cloud CLI locally. Authenticate `gcloud` and select a test project with Compute Engine and IAP enabled. The operator needs inventory read access, permission to manage these compute and network resources, IAP tunnel access and instance metadata SSH support. The runner creates no service account and grants no project roles. It never updates project SSH keys or enables APIs.

Run from a clean checkout. The Git object for Zig `8d57d98` must exist in the checkout or in the repository supplied via `--reference`. The runner reads the two archives directly from Git and transfers them over the instance tunnel.

```sh
export PROJECT_ID=your-test-project
python3 -B bench/cloud/run_vm.py --project "$PROJECT_ID" --zone us-central1-a
```

The command prints a private directory under `.work/`. Keep the directory local. It contains names of other resources in the project. A fresh run generates a new prefix and takes inventories before deployment, during execution and after cleanup.

The guest checks its instance name, installs Clang 19 and the database packages on Debian 12, verifies the tool archives, and builds both release servers on the VM. It runs the CRC and file-format checks, then the six [engine orders](../compare/README.md) and six pairs of E1 through E8. The setup installs PostgreSQL and Redis with distribution packages. Each measured process uses its own data directory and private server instance. A run stops on an incorrect result, missing acknowledgment or incomplete delivery set.

## Check results and teardown

Set `RUN` to the directory printed by the command. These checks read the recorded results without starting any servers.

```sh
node bench/cloud/vm.mjs --verify "$RUN/guest.json"
python3 -B bench/cloud/inventory.py diff "$(basename "$RUN")" "$RUN/before.json" "$RUN/after.json"
python3 -B bench/cloud/proof.py "$RUN" > "$RUN/public-proof.json"
node bench/cloud/report.mjs
```

The last command verifies the published guest measurements, deployment record and documentation tables. The prior commands check your local run. The resource diff compares sorted identity and configuration fields in [inventory.py](inventory.py). It preserves counts and SHA-256 digests in the public proof. A disabled API is recorded as unavailable. It does not count as an empty inventory.

The runner deletes the VM and verifies that its disk is gone. It removes the scoped firewall rule, subnet, VPC and local SSH material. Google Cloud removes the routes with the network. The guest also has a two-hour automatic deletion deadline. This deadline covers the VM and its auto-delete disk only.

If the local controller is interrupted, review `operations.jsonl` and the resources named by that run. Check each numeric resource ID before deleting anything. Use the same order as the runner and record a new snapshot with `python3 -B bench/cloud/inventory.py snapshot "$PROJECT_ID" "$RUN/recheck.json"`. Compare it to `before.json`. A difference outside the run prefix must be investigated independently.

## Managed database coverage

The [deployment record](../results/gcp-inventory.json) includes the outcome of the separate project requested for Firestore and Firebase Realtime Database. Google Cloud denied the [billing account link](https://cloud.google.com/billing/docs/how-to/modify-project). That project was unbilled and contained no database or compute instance. Google reported [`DELETE_REQUESTED`](https://cloud.google.com/resource-manager/reference/rest/v1/projects) after the deletion request. Final removal follows [Google Cloud's recovery period](https://cloud.google.com/resource-manager/docs/creating-managing-projects).
