"""Prepare a single-control-plane or HA BYOH installation with a verified release runtime."""

from ipaddress import IPv4Address, IPv4Network
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory

roles = ("management", "control_plane", "worker")
probe = """set -eu
hostname
. /etc/os-release
printf '%s %s %s\n' "$ID" "$VERSION_ID" "$(dpkg --print-architecture)"
cat /etc/ssh/ssh_host_ed25519_key.pub
ip -j -4 addr show
"""

# Parse the Trainer input with Ruby's standard Psych library, included on macOS.
parse_yaml = """
def reject_duplicate_keys(node)
  children = node.children || []
  if node.is_a?(Psych::Nodes::Mapping)
    keys = children.each_slice(2).map do |key, _|
      abort "expected a scalar mapping key" unless key.is_a?(Psych::Nodes::Scalar)
      key.value
    end
    abort "duplicate mapping key" unless keys.uniq == keys
  end
  children.each { |child| reject_duplicate_keys(child) }
end

source = STDIN.read
begin
  documents = Psych.parse_stream(source).children
  abort "expected one YAML document" unless documents.size == 1
  reject_duplicate_keys(documents.first)
  puts JSON.generate(Psych.safe_load(source))
rescue Psych::Exception => error
  abort error.message
end
"""


class Stop(Exception):
    pass


class SSHAuthDenied(Stop):
    pass


def run(args, timeout=16, **kwargs):
    return subprocess.run(args, text=True, capture_output=True, timeout=timeout, **kwargs)


def ssh(endpoint, user, command, *, interactive=False, pin=None):
    # Discovery uses OpenSSH's configured trust. Root checks use an ephemeral
    # copy of the authenticated key and the same direct path as OKLab.
    args = ["ssh", "-4", "-o", "ConnectTimeout=6", "-o", "HostKeyAlgorithms=ssh-ed25519",
            "-o", f"BatchMode={'no' if interactive else 'yes'}",
            "-o", f"StrictHostKeyChecking={'ask' if interactive else 'yes'}",
            "-o", "UpdateHostKeys=no", "-o", "ControlMaster=no", "-o", "ControlPath=none",
            "-o", "VerifyHostKeyDNS=no", "-o", "ForwardAgent=no",
            "-o", "RemoteCommand=none", "-o", "RequestTTY=no", "-o", "PermitLocalCommand=no",
            "-o", "ClearAllForwardings=yes"]
    with TemporaryDirectory(prefix="byoh-ssh-") as temporary:
        log = Path(temporary) / "ssh.log"
        if pin:
            known = Path(temporary) / "known_hosts"
            known.write_text(f"{endpoint} ssh-ed25519 {pin}\n")
            args += ["-F", "/dev/null", "-o", "GlobalKnownHostsFile=/dev/null",
                     "-o", f"UserKnownHostsFile={known}", "-o", "KnownHostsCommand=none"]
        result = run([*args, "-v", "-E", str(log), "-l", user, endpoint, command],
                     timeout=90 if interactive else 16)
        trace = log.read_text(errors="replace") if log.is_file() else ""
    if result.returncode:
        diagnostics = result.stderr + "\n" + trace
        if "Host key verification failed" in diagnostics or "IDENTIFICATION HAS CHANGED" in diagnostics:
            hint = "run make discover for first contact; investigate any changed OpenSSH key before continuing"
        elif result.returncode == 255 and "Permission denied (" in diagnostics:
            hint = f"authorize your public key for {user} and verify the SSH agent/default identity"
        elif result.returncode != 255:
            raise Stop(f"{user}@{endpoint}: {result.stderr.strip() or 'remote command failed'}")
        else:
            route = run(["/sbin/route", "-n", "get", endpoint] if sys.platform == "darwin"
                        else ["ip", "-4", "route", "get", endpoint])
            path = [line.strip() for line in route.stdout.splitlines()
                    if sys.platform != "darwin" or "interface:" in line or "gateway:" in line]
            hint = "check the private VPN route, return path and TCP 22"
            if path:
                hint += f" (operator route: {', '.join(path)})"
        reason = [line for line in diagnostics.splitlines()
                  if line and not re.match(r"debug[0-9]:|Transferred:|Bytes per second:", line)]
        summary = (reason[-1] if reason else "SSH failed").removeprefix(f"{user}@{endpoint}: ")
        error = SSHAuthDenied if "Permission denied (" in diagnostics and result.returncode == 255 else Stop
        raise error(f"{user}@{endpoint}: {summary.rstrip('.')}. {hint[0].upper() + hint[1:]}.")
    fingerprints = re.findall(r"(?m)^debug1: Server host key: ssh-ed25519 (SHA256:[A-Za-z0-9+/]{43})", trace)
    if len(fingerprints) != 1:
        raise Stop(f"{endpoint}: could not read the ED25519 fingerprint from the authenticated SSH session")
    logins = re.findall(r"(?m)^debug1: Server accepts key: .*? (SHA256:[A-Za-z0-9+/]{43})(?:\s|$)", trace)
    login_key = logins[0] if len(logins) == 1 and 'using "publickey"' in trace else None
    return result.stdout.strip(), fingerprints[0], login_key


def object_at(value, field, *allowed):
    if not isinstance(value, dict):
        raise Stop(f"{field} must be a mapping")
    unknown = value.keys() - set(allowed)
    if unknown:
        raise Stop("unsupported field(s): " + ", ".join(f"{field}.{key}" for key in sorted(unknown)))
    return value


def load_config():
    path = Path(os.environ["CONFIG"]).absolute()
    if not path.is_file():
        raise Stop(f"{path}: copy hosts.yaml.tpl to hosts.yaml and fill in the host details")
    if path.stat().st_mode & 0o022 or path.stat().st_size > 65536:
        raise Stop(f"{path}: use a small configuration writable only by its owner")
    try:
        parsed = run(["ruby", "-rpsych", "-rjson", "-e", parse_yaml], input=path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise Stop("Ruby with its standard Psych library is required to read the Trainer YAML") from None
    if parsed.returncode:
        raise Stop(f"{path}: {parsed.stderr.strip()}")
    data = object_at(json.loads(parsed.stdout), path.name, "format", "cluster", "ssh_user", "api_ip", "collector",
                     "protection", *roles)
    if data.get("format") != "ok-byoh-quickstart/v1":
        raise Stop(f"{path}: expected the user configuration from hosts.yaml.tpl")
    cluster = data.get("cluster")
    if (not isinstance(cluster, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", cluster)
            or cluster.endswith("-") or cluster in ("default", "management") or cluster.startswith("kube-")):
        raise Stop("set cluster to a name of at most 31 lowercase letters, digits or hyphens, beginning with a letter")
    if data.get("protection", "none") not in ("none", "guard"):
        raise Stop("set protection to none or guard")
    user = data.get("ssh_user", "ubuntu")
    if not isinstance(user, str) or not re.fullmatch(r"[a-z_][a-z0-9_-]*", user):
        raise Stop("set ssh_user to a Linux account name")
    collector = None
    if "collector" in data:
        collector = object_at(data.get("collector"), "collector", "ssh_host", "fingerprint", "path")
        if (not all(isinstance(value, str) for value in collector.values())
                or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", collector.get("ssh_host") or "")
                or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", collector.get("fingerprint") or "")
                or collector.get("path") != "/srv/okx-audit"):
            raise Stop("set the Linux audit collector host, verified ED25519 fingerprint and /srv/okx-audit path")
    planes = data.get("control_plane")
    if not isinstance(planes, list):
        planes = [planes]
    if len(planes) not in (1, 3):
        raise Stop("use one or three control planes")
    targets = []
    for role, entry in [("management", data.get("management")),
                        *(("control_plane", cp) for cp in planes), ("worker", data.get("worker"))]:
        spec = object_at(entry, role, "guest_ip", "ssh_endpoint")
        raw = spec.get("guest_ip")
        endpoint = spec.get("ssh_endpoint", raw)
        try:
            if not isinstance(raw, str):
                raise ValueError()
            address = IPv4Address(raw)
        except ValueError:
            raise Stop(f"{role}.guest_ip must be the private IPv4 address assigned to the VM") from None
        if (address.is_loopback or address.is_multicast or address.is_link_local or address.is_unspecified
                or not isinstance(endpoint, str)
                or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", endpoint)):
            raise Stop(f"{role}: use a routed guest IPv4 address and an optional SSH hostname or IPv4 address")
        targets.append((role, raw, endpoint))
    addresses = {address for _, address, _ in targets}
    endpoints = {endpoint for _, _, endpoint in targets}
    if len(addresses) != len(targets) or len(endpoints) != len(targets):
        raise Stop("each VM needs a distinct address and SSH endpoint")
    if collector is not None and collector["ssh_host"] in addresses | endpoints:
        raise Stop("keep the audit collector separate from all installation hosts")
    api = data.get("api_ip", targets[1][1] if len(planes) == 1 else None)
    if len(planes) == 3 or "api_ip" in data:
        if (not isinstance(api, str) or api in addresses | endpoints
                or (collector is not None and api == collector["ssh_host"])
                or not any(IPv4Address(api) in IPv4Network(net)
                           for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))):
            raise Stop("set api_ip to a separate private IPv4 frontend")
    if any(IPv4Address(ip) in IPv4Network(net) for ip in addresses | {api}
           for net in ("10.244.0.0/16", "10.96.0.0/12")):
        raise Stop("keep hosts and api_ip outside the v1.2.3 Pod and Service ranges")
    return cluster, user, targets, api, collector, data.get("protection")


def discover(user, targets, interactive):
    hosts = []
    failed = False
    for role, raw, endpoint in targets:
        try:
            result, fingerprint, _ = ssh(endpoint, user, probe, interactive=interactive)
            hostname, operating_system, host_key, addresses = result.split("\n", 3)
            parts = host_key.split()
            if len(parts) < 2 or parts[0] != "ssh-ed25519":
                raise Stop(f"{endpoint}: the guest did not report an ED25519 public host key")
            key = parts[1]
            measured = run(["ssh-keygen", "-E", "sha256", "-lf", "-"], input=f"ssh-ed25519 {key}\n", check=True)
            if measured.stdout.split()[1] != fingerprint:
                raise Stop(f"{endpoint}: the guest host key file differs from the authenticated SSH key")
            interfaces = {entry["ifname"]: [info["local"] for info in entry["addr_info"]]
                          for entry in json.loads(addresses) if entry["ifname"] != "lo"}
            matches = [name for name, ips in interfaces.items() if raw in ips]
            print(f"{role}: {hostname} via {endpoint}; guest {raw} ({', '.join(matches) or 'not assigned'})")
            print(f"  {operating_system}; {fingerprint}; interfaces {json.dumps(interfaces)}")
            hosts.append(dict(role=role, hostname=hostname, address=raw, endpoint=endpoint,
                              key=key, fingerprint=fingerprint, system=operating_system, matches=matches))
        except (Stop, ValueError, IndexError, KeyError, subprocess.SubprocessError) as error:
            print(f"FAIL {role}: {error}", file=sys.stderr)
            failed = True
    if failed:
        raise Stop("discovery failed; correct the errors above")
    return hosts


def host_input_errors(hosts):
    errors = []
    for field in ("hostname", "address", "fingerprint"):
        if len({host[field] for host in hosts}) != len(hosts):
            errors.append(f"each VM needs a distinct {field}")
    for host in hosts:
        name = host["hostname"]
        if len(host["matches"]) != 1:
            errors.append(f"{name}: {host['address']} must be assigned to exactly one guest interface")
        if host["system"] != "ubuntu 24.04 amd64":
            errors.append(f"{name}: use Ubuntu 24.04 amd64")
    return errors


def runtime_endpoint(host):
    return host["endpoint"] if host["role"] == "management" else host["address"]


def readiness_query(host, hosts):
    checks = "id -u; test ! -e /run/reboot-required || echo reboot-required; "
    checks += "timedatectl show -p NTPSynchronized --value 2>/dev/null || echo ntp-unknown; "
    for peer in hosts:
        if peer is not host:
            address = shlex.quote(peer["address"])
            checks += f"ip -4 route get {address} >/dev/null 2>&1 || echo 'no guest route to {address}'; "
    return checks


def readiness_errors(host, output):
    name = host["hostname"]
    result = output.splitlines()
    errors = [f"{name}: {line}" for line in result if line.startswith("no guest route")]
    if "reboot-required" in result:
        errors.append(f"{name}: resolve the pending reboot before using reboot=false")
    if "yes" not in result:
        errors.append(f"{name}: verify time synchronization (timedatectl NTPSynchronized)")
    return errors


def direct_ssh(host, user, command):
    target = runtime_endpoint(host)
    output, fingerprint, login_key = ssh(target, user, command, pin=host["key"])
    if fingerprint != host["fingerprint"]:
        raise Stop(f"{target}: SSH host key differs from the discovery key")
    return output, login_key


def root_readiness(host, hosts):
    target = runtime_endpoint(host)
    output, _ = direct_ssh(host, "root", readiness_query(host, hosts))
    if output.splitlines()[:1] != ["0"]:
        raise Stop(f"root@{target}: expected UID 0 from a noninteractive shell")
    return readiness_errors(host, output)


def preflight(hosts, api):
    errors = host_input_errors(hosts)
    for host in hosts:
        role = host["role"]
        try:
            errors.extend(root_readiness(host, hosts))
            print(f"{role}: root SSH verified at {runtime_endpoint(host)}")
        except (Stop, subprocess.SubprocessError) as error:
            errors.append(f"{role}: {error}")
    print(f"API TCP 6443: allow access to {hosts[0]['address']} and {api} from the operator and guests.")
    print("The API listener checks are pending until bootstrap and provisioning.")
    if errors:
        for error in errors:
            print(f"FAIL {error}", file=sys.stderr)
        raise Stop("preflight failed; no configuration generated")


def local_public_key(fingerprint):
    # Look up the key that OpenSSH just used. Read public material only.
    agent = run(["ssh-add", "-L"], timeout=5)
    keys = agent.stdout.splitlines()
    for path in (Path.home() / ".ssh").glob("id_*.pub"):
        if path.is_file() and path.stat().st_size < 16384:
            keys.extend(path.read_text().splitlines())
    for line in keys:
        fields = line.split()
        if len(fields) >= 2 and fields[0] in ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256",
                                              "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"):
            key = " ".join(fields[:2])
            measured = run(["ssh-keygen", "-E", "sha256", "-lf", "-"], input=key + "\n")
            if measured.returncode == 0 and measured.stdout.split()[1] == fingerprint:
                return key
    raise Stop("the authenticated login key is unavailable as a public key in the SSH agent or a default .pub file")


def inspect_authorization(host, user, key, marker, expected=""):
    action = "apply" if expected else "inspect"
    prepare_host = Path(__file__).with_name("prepare_host.py").read_text(encoding="utf-8")
    command = shlex.join(["sudo", "-n", "-k", "/usr/bin/python3", "-I", "-B", "-c",
                          prepare_host, action, user, key, marker, expected])
    output, _ = direct_ssh(host, user, command + ' "$SSH_CONNECTION"')
    return json.loads(output)


def prepare_plans(hosts, user, marker):
    plans, errors = [], host_input_errors(hosts)
    for host in hosts:
        target = runtime_endpoint(host)
        label = f"{host['role']} {host['hostname']} via {target}"
        try:
            try:
                health = root_readiness(host, hosts)
            except SSHAuthDenied:
                facts, fingerprint = direct_ssh(host, user, readiness_query(host, hosts))
                if not fingerprint:
                    raise Stop("could not identify the existing noninteractive public-key login")
                key = local_public_key(fingerprint)
                plan = inspect_authorization(host, user, key, marker)
                plans.append((host, key, fingerprint, plan))
                health = readiness_errors(host, facts)
                print(f"{label}: add {fingerprint} to /root/.ssh/authorized_keys "
                      f"(from {plan['source']}, restrict, {marker}; policy {plan['root_login']})")
            else:
                print(f"{label}: root SSH already works")
            errors.extend(health)
        except (Stop, ValueError, OSError, subprocess.SubprocessError) as error:
            errors.append(f"{label}: {error}")
    if len({fingerprint for _, _, fingerprint, _ in plans}) > 1:
        errors.append("the hosts use different login keys; use a single approved operator identity for preparation")
    if errors:
        for error in errors:
            print(f"BLOCKED {error}", file=sys.stderr)
        raise Stop("preparation blocked; no host changes applied")
    return plans


def prepare(cluster, user, hosts, api):
    marker = f"ok-byoh-quickstart:{cluster}"
    print(f"Preparation plan for {cluster}")
    plans = prepare_plans(hosts, user, marker)
    if not plans or os.environ["PLAN"] == "1":
        print("Plan complete; no host changes applied.")
        return
    print("The approved key will allow direct root command execution until its entry is removed.")
    if not sys.stdin.isatty() or input(f"Type prepare {cluster} to approve these entries: ") != f"prepare {cluster}":
        raise Stop("preparation was not approved; no host changes applied")
    print("Rechecking the approved plan.")
    if prepare_plans(hosts, user, marker) != plans:
        raise Stop("preparation plan changed; no host changes applied")
    for host, key, fingerprint, plan in plans:
        name = host["hostname"]
        try:
            inspect_authorization(host, user, key, marker, expected=plan["snapshot"])
        except (Stop, ValueError, OSError, subprocess.SubprocessError) as error:
            raise Stop(f"{name}: apply did not complete ({error}); inspect for entry {marker} before retrying") from None
        print(f"APPLIED {name}: {marker} {fingerprint}")
        health = root_readiness(host, hosts)
        if health:
            raise Stop("; ".join(health))
    preflight(hosts, api)
    print("PASS: prepared hosts meet the local preflight checks.")


def render(cluster, hosts, api, collector, protection):
    oklab = Path(os.environ["OK_INSTALLER_RELEASE_DIR"]) / "oklab"
    sys.path.insert(0, str(oklab / "lib"))
    import installation
    from release_runtime import verified_runtime
    from workspace_tools import Stop as RuntimeStop
    import yaml

    management = hosts[0]
    data = {"format": "ok-installation/v1", "name": cluster,
            "management": {"ssh_host": management["endpoint"], "api_address": management["address"],
                           "fingerprint": management["fingerprint"]},
            "destroy_without_backup": True}
    if collector is not None:
        data["collector"] = collector
    if protection is not None:
        data["protection"] = protection
    inventory = {"hosts": {}, "workloads": {cluster: {}},
                 "listeners": {cluster: [{"host": api, "port": 6443}]}}
    for host in hosts[1:]:
        name = host["hostname"]
        inventory["hosts"][name] = {"private_ip": host["address"],
                                    "ssh_fingerprint": host["fingerprint"], "reboot": False}
        inventory["workloads"][cluster][name] = host["role"].replace("_", "-")
    content = yaml.safe_dump(inventory, sort_keys=False)
    checksum = hashlib.sha256(content.encode()).hexdigest()
    try:
        runtime = verified_runtime(oklab)
        # ok init binds these two fields itself. Validate the same pair in private staging.
        bound = dict(data, release=runtime.digest, inventory_sha256="sha256:" + checksum)
        with TemporaryDirectory() as temporary:
            profile = Path(temporary).resolve() / "profile.json"
            profile.write_text(json.dumps(bound))
            (profile.parent / f"hosts-{checksum}.yaml").write_text(content)
            installation.management_inputs(installation.profile(profile, runtime), runtime, profile)
    except RuntimeStop as error:
        raise Stop(str(error)) from None
    return {"installation.json": json.dumps(data, indent=2) + "\n",
            "hosts.yaml": content}


def check_output(destination, files):
    base = destination.parent
    if os.path.lexists(base):
        info = base.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Stop(f"{base}: use an owner-only output directory")
    if not os.path.lexists(destination):
        return False
    if destination.is_symlink() or not destination.is_dir():
        raise Stop(f"{destination}: expected a generated directory")
    for name, content in files.items():
        path = destination / name
        if path.is_symlink() or not path.is_file() or path.read_text() != content:
            raise Stop(f"{path}: generated files differ; archive the pair before regenerating")
    return True


def publish(destination, files):
    base = destination.parent
    base.mkdir(mode=0o700, exist_ok=True)
    if check_output(destination, files):
        return
    lock = base / f".{destination.name}.lock"
    lock.mkdir()
    try:
        if check_output(destination, files):
            return
        with TemporaryDirectory(prefix=".byoh-", dir=base) as temporary:
            staged = Path(temporary) / "pair"
            staged.mkdir()
            for name, content in files.items():
                (staged / name).write_text(content)
            staged.rename(destination)
    finally:
        lock.rmdir()


def main(target):
    if sys.version_info < (3, 9):
        raise Stop("Python 3.9 or later is required for the local checks")
    cluster, user, targets, api, collector, protection = load_config()
    hosts = discover(user, targets, target == "discover" and sys.stdin.isatty())
    if collector is not None and collector["fingerprint"] in {host["fingerprint"] for host in hosts}:
        raise Stop("the audit collector must have its own host identity")
    if target == "discover":
        return
    if target == "prepare":
        prepare(cluster, user, hosts, api)
        return
    preflight(hosts, api)
    if target == "preflight":
        print("PASS: SSH and basic host preflight. Run make generate for signed runtime validation.")
        return
    files = render(cluster, hosts, api, collector, protection)
    destination = Path("out") / cluster
    existing = check_output(destination, files)
    if existing:
        print(f"{destination}: existing files match the verified inputs.")
    else:
        print("Policy: a later approved teardown may remove Kubernetes data without making a recovery backup.")
        if not sys.stdin.isatty() or input("Type without-backup to accept this policy: ") != "without-backup":
            raise Stop("teardown policy was not accepted; no configuration generated")
        publish(destination, files)
        print(f"Wrote {destination}/installation.json and hosts.yaml.")
    print(f"Next, run personally: ok init --context {cluster} --inventory ./{destination}/hosts.yaml --file ./{destination}/installation.json")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main(sys.argv[1])
    except (Stop, OSError, ValueError, subprocess.SubprocessError, EOFError) as error:
        sys.exit(f"STOP: {error}")
