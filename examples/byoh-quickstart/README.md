# BYOH Quickstart for OK CLI

Bring three dedicated Ubuntu 24.04 amd64 hosts for management, one control plane and one worker. This example supports [OK CLI v1.2.0](https://github.com/openkubes/ok-cluster/releases/tag/v1.2.0) and the signed v1.2.1 acceptance build. Run the Quickstart from a private copy of this directory on an Apple Silicon Mac or an Ubuntu 24.04 amd64 operator machine.

## 1. Prepare the operator and network

- Install Make, Python 3.9 or later, Ruby with Psych, OpenSSH, jq and kubectl. On Ubuntu 24.04, install `make python3 ruby openssh-client iproute2 jq` through APT and [install a compatible kubectl](https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/). On macOS, the system tools and Xcode Command Line Tools supply Make, Python, Ruby and OpenSSH. Check `python3 --version` and `ruby -rpsych -e 'puts Psych::VERSION'`.
- Give the hosts private IPv4 addresses with guest-to-guest connectivity, working DNS and synchronized clocks. Allow the package and registry access required by the release. The operator needs TCP 22 to the management SSH endpoint and the control plane and worker guest IPs. The operator and guests need private access to TCP 6443 on the management and control plane guest IPs. The APIs start during installation.
- Authorize the operator's public key for the normal SSH login on all three hosts through their existing access procedure or cloud-init. Keep the private key on the operator machine. If root SSH is already available, use it for the preflight. Otherwise `make prepare` uses the normal account and its existing noninteractive sudo access. Host policy must already permit key-only, noninteractive root SSH.

### When a Mac cannot route to the guest addresses

Use a **dedicated Linux admin node** on the private guest network. Connect to its normal SSH account over your existing private access path, then run Make, OK CLI and kubectl there. The admin node needs direct routes to all three guests and both APIs. Use its own SSH identity and authorize only its public key for the normal account on the guests. Keep workspace files, the installer cache and the exported kubeconfig private on the admin node. The admin node stays outside the three-host installation inventory. SSH access from the Mac to an admin endpoint alone only establishes the first hop.

## 2. Configure the hosts

```sh
cp hosts.yaml.tpl hosts.yaml
chmod 600 hosts.yaml
```

Edit `hosts.yaml`. Set the cluster name, SSH username and each guest's private IPv4 address. Leave `ssh_endpoint` out for direct routing. Set it if discovery uses a separate DNS name, SSH alias or VPN address. For management, the endpoint also goes to OK CLI and must work on TCP 22 without an SSH alias. Control-plane and worker overrides are for discovery only. The released runtime still reaches these hosts directly at their guest IPs.

## 3. Run the Quickstart

Install the platform-specific OK CLI bundle with its checksum and release verification instructions. Use the bundle installer's default `$HOME/.local/bin/ok` path so the signed runtime can find its independent verifier on macOS and Linux. The runtime checks that other users cannot replace the verifier, including through a group-writable install directory. Confirm that `ok version` reports the build you intend to use.

For v1.2.0, pull and verify the published runtime:

```sh
release=sha256:7c61b91f2cd18d948f05ae6fd6701512c7fcb60ba724bd6b2e876dc3a41a86e9
ok installer pull "ghcr.io/openkubes/ok-installer@$release" --version v1.2.0
ok installer verify "$release"
```

For v1.2.1 private acceptance, obtain the owner's signed OCI layout and use its absolute path below:

```sh
release=sha256:2667b09c3ea249743990637fa78e1100113e6fe69744bc6ae098d33da73d6d6a
ok installer pull "oci-layout:/absolute/path/to/oci-layout@$release" --version v1.2.1
ok installer verify "$release"
```

On first contact, run `make discover` in a terminal. Confirm each SSH key against a trusted console or administrator record before accepting it. Discovery derives fingerprints from the authenticated connection and verifies the guest's ED25519 key. A changed identity stops the workflow. Discovery leaves the guests untouched and first-use trust can add a local `known_hosts` entry.

Once the host keys are trusted, run:

```sh
make ready
```

`make ready` runs preparation, preflight and generation in order, even when parallel Make is enabled. It stops on the first failure or declined approval. You can also run each target on its own:

1. **`make prepare`** shows the proposed root authorizations. Type `prepare <cluster>` to approve them. Each new entry uses OpenSSH's `restrict` option and is limited to the source IPv4 address the guest sees. Existing entries and daemon settings stay in place. Hosts with working root SSH need no change. Use `make prepare PLAN=1` for a plan without changes. To undo an applied entry, use the existing sudo account to remove only the line with the reported public-key fingerprint and exact `ok-byoh-quickstart:<cluster>` marker.
2. **`make preflight`** checks noninteractive, pinned root SSH, host addresses, Ubuntu version, guest routes, clock synchronization and pending reboots. Discovery, preparation and preflight work without the signed runtime.
3. **`make generate`** verifies the signed runtime for your CLI, repeats preflight, validates the profile and derives the native inventory. Type `without-backup` to select `destroy_without_backup`. A later separately approved teardown can remove Kubernetes data without making a recovery backup. This example uses host-local audit and leaves reboots disabled.

Edit only your top-level `hosts.yaml`. The output under `out/<cluster>/` contains `installation.json`, pinned to the verified runtime, and the native OKLab `hosts.yaml` derived from it. Keep both private. Generation refuses to overwrite a differing pair. Archive earlier outputs if they differ when regenerating.

## 4. Install, export access and verify Kubernetes

Set `cluster` to the name in your input. Run these installer commands yourself and review the scope printed by `ok up` before approving it.

```sh
cluster=first-byoh
ok init --context "$cluster" --file "./out/$cluster/installation.json"
ok up
ok status --cluster "$cluster"
```

Once status confirms provisioning and protection, export the workload kubeconfig and check the API and nodes:

```sh
umask 077
config="./out/$cluster/workload.kubeconfig"
ok kubeconfig --cluster "$cluster" --output "$config"
kubectl --kubeconfig "$config" get --raw='/readyz'
kubectl --kubeconfig "$config" wait --for=condition=Ready nodes --all --timeout=120s
kubectl --kubeconfig "$config" get nodes -o wide
```

Expect an API response of `ok` and two Ready nodes, the control plane and worker. Keep the exported kubeconfig private. If installation stops partway through, keep the same context and inputs and follow the [v1.2.0 recovery guidance](https://github.com/openkubes/ok-cluster/blob/v1.2.0/docs/byoh-installation.md).

## Test the example

From the repository root, run `python3 -B tests/byoh_quickstart_test.py` for offline fixtures. Set `OK_QUICKSTART_TEST_SIGNED=1` after installing a supported CLI and its signed runtime to test generation as well. The tests use temporary workspaces and fixture SSH endpoints. They do not operate on a cluster.
