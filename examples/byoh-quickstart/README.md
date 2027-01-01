# OpenKubes BYOH Quickstart v1.3.0 (release candidate)

> **Pre-release.** v1.3.0 is a release candidate for acceptance testing. It is not the stable release and is not production-ready. Stable promotion requires the completed v1.3.0 acceptance program. See the [v1.3.0 release notes](https://github.com/openkubes/ok-cluster/releases/tag/v1.3.0) for the qualified scope and known limitations.

Use this Trainer lesson to install Kubernetes v1.36.6 on fresh Ubuntu 24.04 hosts. The acceptance scope of this release candidate is a **single control plane** with one worker. A separate Ubuntu 24.04 amd64 host runs dedicated management. HA is not qualified in this release candidate. Run every command from the same operator account, outside these hosts. Start with clean hosts and a fresh cluster name.

v1.3.0 supports **fresh installations only**. Installations made with earlier releases are not transitioned to v1.3.0. The release refuses that transition by design. Keep an earlier CLI that manages existing installations unchanged. Use a separate operator account for this release candidate.

## 1. Prepare the operator and network

- Install Make, Python 3.9 or later, Ruby with Psych, OpenSSH, jq and kubectl. On Ubuntu 24.04, install `make python3 ruby openssh-client iproute2 jq curl libdigest-sha-perl` through APT and [install a compatible kubectl](https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/). On macOS, the system tools and Xcode Command Line Tools supply Make, Python, Ruby and OpenSSH. Check `python3 --version` and `ruby -rpsych -e 'puts Psych::VERSION'`.
- Give the hosts private IPv4 addresses with guest-to-guest connectivity, working DNS and synchronized clocks. Allow the package and registry access required by the release. The operator needs TCP 22 to the management SSH endpoint and the control plane and worker guest IPs. The operator and guests need private access to TCP 6443 on the management IP and the control plane. The APIs start during installation.
- Authorize the operator's public key for the normal SSH login on all hosts through their existing access procedure or cloud-init. Keep the private key on the operator machine. If root SSH is already available, use it for the preflight. Otherwise `make prepare` uses the normal account and its existing noninteractive sudo access. Host policy must already permit key-only, noninteractive root SSH.

### When a Mac cannot route to the guest addresses

Use a **dedicated Linux admin node** on the private guest network. Connect to its normal SSH account over your existing private access path, then run Make, OK CLI and kubectl there. The admin node needs direct routes to all guests and both APIs. Use its own SSH identity and authorize only its public key for the normal account on the guests. Keep workspace files, the installer cache and the exported kubeconfig private on the admin node. The admin node stays outside the installation inventory. SSH access from the Mac to an admin endpoint alone only establishes the first hop.

### API and audit prerequisites

Keep addresses outside Pod 10.244.0.0/16 and Service 10.96.0.0/12 ranges.

Kubernetes API auditing is mandatory. By default, management and control-plane hosts retain their own logs. No collector or root SSH to the operator is needed. Local logs share the host’s failure domain.

Obtain each guest’s ED25519 fingerprint independently from a trusted console (`ssh-keygen -E sha256 -lf /etc/ssh/ssh_host_ed25519_key.pub`).

## 2. Install and verify the release

Download the [v1.3.0 pre-release](https://github.com/openkubes/ok-cluster/releases/tag/v1.3.0) into a private directory. Take the SHA-256 of the archive for your platform from the release notes and confirm it through a second, independent channel. Use the following commands for a fresh CLI installation. The runtime looks for an independently installed verifier in trusted directories. Use your own account and the default installation location.

```sh
umask 077
base=https://github.com/openkubes/ok-cluster/releases/download/v1.3.0
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) platform=linux-amd64 ;;
  Linux-aarch64) platform=linux-arm64 ;;
  Darwin-arm64) platform=darwin-arm64 ;;
  *) echo "Use a Linux amd64, Linux arm64 or Apple Silicon operator"; exit 1 ;;
esac
sha=PASTE_THE_CONFIRMED_SHA256_FOR_YOUR_PLATFORM
archive=ok-v1.3.0-$platform.tar.gz
curl -fsSLO "$base/install-ok.sh" &&
curl -fsSLO "$base/$archive" &&
echo '9cd062365c0976af73ba05b65a358445bf43abb089a25628c9247395e5c811b6  install-ok.sh' | shasum -a 256 -c - &&
sh install-ok.sh --archive "$archive" --sha256 "$sha" --link
export PATH="$HOME/.local/bin:$PATH"
ok version
```

Stop on any error. Expect `v1.3.0 3b453e04634f3a2aaae38c2d9c423ae6ee81425b`. Pull and verify the signed runtime before preparing hosts.

```sh
release=sha256:b2b585fb39d1e7cabaf2add650fc2f31ce9582ac0163a97aa8c7ca4211969d5a
ok installer pull "ghcr.io/openkubes/ok-installer@$release" --version v1.3.0 &&
ok installer verify "$release"
```

## 3. Configure the hosts

From the extracted `byoh-quickstart-v1.3.0` directory, create your private input once.

```sh
cp -n hosts.yaml.tpl hosts.yaml
chmod 600 hosts.yaml
```

Edit `hosts.yaml`. Set the cluster name, SSH username and each guest's private IPv4 address. Leave `ssh_endpoint` out for direct routing. Set it if discovery uses a separate DNS name, SSH alias or VPN address. For management, the endpoint also goes to OK CLI and must work on TCP 22 without an SSH alias. Control-plane and worker overrides are for discovery only. The released runtime still reaches these hosts directly at their guest IPs.

For this release candidate, use a single control plane. Remove `api_ip` and keep just the first `control_plane` entry. Its guest IP serves the API directly.

Protection defaults to `none`. To enable the No-Replacement Guard for this cluster, uncomment `protection: guard` in `hosts.yaml` before `make generate`. The choice applies for the lifetime of the installation.

### Optional off-host archive

For the standard Trainer installation, **omit the entire `collector` block**. Continue to step 4.

For an independent archive, add this top-level block to `hosts.yaml` before discovery. Use an existing Linux collector outside the management and workload hosts with systemd, approved noninteractive root SSH and dedicated storage. Verify its ED25519 fingerprint independently. The Quickstart does not prepare collector access.

```yaml
collector:
  ssh_host: audit.example.test
  fingerprint: "SHA256:<verified ED25519 fingerprint>"
  path: /srv/okx-audit
```

A separate Linux operator can act as the collector by setting `ssh_host: localhost` with its own fingerprint and approved root SSH to localhost. Both collector modes add off-host archiving to the mandatory local audit logs. Use the same generated-file commands below for all modes.

## 4. Discover and prepare

```sh
make discover
```

Use a terminal for first contact. Confirm each SSH key against a trusted console or administrator record before accepting it. Discovery derives fingerprints from the authenticated connection and verifies the guest's ED25519 key. A changed identity stops the workflow. Discovery leaves the guests untouched and first-use trust can add a local `known_hosts` entry.

Once the host keys are trusted, run:

```sh
make ready
```

`make ready` runs preparation, preflight and generation in order, even when parallel Make is enabled. It stops on the first failure or declined approval. You can also run each target on its own:

1. **`make prepare`** shows the proposed root authorizations. Type `prepare <cluster>` to approve them. Each new entry uses OpenSSH's `restrict` option and is limited to the source IPv4 address the guest sees. Existing entries and daemon settings stay in place. Hosts with working root SSH need no change. Use `make prepare PLAN=1` for a plan without changes. To undo an applied entry, use the existing sudo account to remove only the line with the reported public-key fingerprint and exact `ok-byoh-quickstart:<cluster>` marker.
2. **`make preflight`** checks noninteractive, pinned root SSH, host addresses, Ubuntu version, guest routes, clock synchronization and pending reboots. Discovery, preparation and preflight work without the signed runtime.
3. **`make generate`** verifies the signed runtime for your CLI, repeats preflight, validates the profile and derives the native inventory. Type `without-backup` to select `destroy_without_backup`. A later separately approved teardown can remove Kubernetes data without making a recovery backup. Guest reboots are disabled. If a host needs a reboot, resolve it before retrying.

If preparation stops after applying some entries, review the reported hosts and correct the cause. Repeat `make ready` with the same inputs. Existing working root access is rechecked.

Edit only your top-level `hosts.yaml`. The output under `out/<cluster>/` contains `installation.json` and the matching native inventory `hosts.yaml`. The CLI binds both to its signed release during initialization. Keep both private. Generation refuses to overwrite a differing pair. Archive earlier outputs if they differ when regenerating.

## 5. Install, export access and verify Kubernetes

Set `cluster` to the name in your input. Run these installer commands yourself and review the scope printed by `ok up` before approving it.

```sh
cluster=first-byoh
ok init --context "$cluster" --inventory "./out/$cluster/hosts.yaml" --file "./out/$cluster/installation.json"
ok context
```

Confirm the active context, runtime digest and generated inventory. Stop if anything differs. Run the deployment separately. Review each plan for the management host, workload members, endpoint, audit settings, protection and teardown policy. Approve only the intended scope.

```sh
ok up
ok status --cluster "$cluster"
```

Once status confirms provisioning, export the workload kubeconfig and check the API and nodes:

```sh
umask 077
config="./out/$cluster/workload.kubeconfig"
ok kubeconfig --cluster "$cluster" --output "$config"
kubectl --kubeconfig "$config" get --raw='/readyz'
kubectl --kubeconfig "$config" wait --for=condition=Ready nodes --all --timeout=120s
kubectl --kubeconfig "$config" get nodes -o wide
```

Expect an API response of `ok` and two Ready workload nodes, both at v1.36.6 with the intended internal IPs. Keep the exported kubeconfig private. If installation stops partway through, keep the same context and inputs and follow the [v1.3.0 recovery guidance](https://github.com/openkubes/ok-cluster/blob/v1.3.0/docs/byoh-installation.md).

## Kubernetes upgrade

The supported Kubernetes upgrade path in v1.3.0 is the single control-plane patch upgrade from v1.36.6 to v1.36.7. It succeeded on a real host with a predecessor development build (F-4.1). Acceptance with this signed release candidate on real hosts is still pending (acceptance rows 3 and 4 in the release notes). Confirm all nodes are Ready before the upgrade lesson.

## Contributor tests from a source checkout

From the repository root, run `python3 -B tests/byoh_quickstart_test.py` for offline fixtures. Set `OK_QUICKSTART_TEST_SIGNED=1` after installing the released CLI and verifying its runtime with an explicit, absolute `XDG_DATA_HOME` to test generation and isolated `ok init` as well. The tests use temporary workspaces and fixture SSH endpoints. They do not operate on a cluster.
