"""Inspect or append one scoped SSH authorization using the guest's existing sudo policy."""

import fcntl
import hashlib
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys


def trusted_directory(path, owner):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
        sys.exit(f"unsupported ownership or permissions on {path}")


def key_file(path, owner):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, owner)
            or info.st_mode & 0o022 or info.st_nlink != 1 or info.st_size > 1048576):
        sys.exit(f"unsupported authorization file {path}")
    return path.read_bytes()


def sshd_policy(account, source, local, port):
    match = f"user={account},host={source},addr={source},laddr={local},lport={port}"
    raw = subprocess.check_output(["/usr/sbin/sshd", "-T", "-C", match], text=True, timeout=5)
    options = dict(line.split(" ", 1) for line in raw.splitlines() if " " in line)
    paths = options.get("authorizedkeysfile", "").split()
    if (paths not in ([".ssh/authorized_keys"], [".ssh/authorized_keys", ".ssh/authorized_keys2"])
            or options.get("authorizedkeyscommand", "none") != "none"
            or options.get("trustedusercakeys", "none") != "none"
            or options.get("usedns", "no") != "no"):
        sys.exit(f"{account}: SSH authorization uses a custom or centralized policy; contact the host administrator")
    return raw, options, paths


def append_key(path, previous, line):
    owner = os.geteuid()
    if not path.parent.exists():
        path.parent.mkdir(mode=0o700)
    trusted_directory(path.parent, owner)
    flags = os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW
    if previous is None:
        flags |= os.O_CREAT | os.O_EXCL
    with os.fdopen(os.open(path, flags, 0o600), "a+b") as keys:
        fcntl.flock(keys, fcntl.LOCK_EX | fcntl.LOCK_NB)
        info = os.fstat(keys.fileno())
        keys.seek(0)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022
                or info.st_nlink != 1 or not os.path.samestat(info, path.lstat())
                or keys.read(1048577) != (previous or b"")):
            sys.exit("root authorization file changed after the plan")
        separator = b"\n" if previous and not previous.endswith(b"\n") else b""
        keys.write(separator + line + b"\n")
        keys.flush()
        os.fsync(keys.fileno())


def main():
    action, user, public_key, marker, expected, connection = sys.argv[1:]
    if os.geteuid() != 0 or user == "root" or os.environ.get("SUDO_USER") != user:
        sys.exit("use an existing non-root SSH account with approved sudo access")
    source, _, local, port = connection.split()
    source, local = str(IPv4Address(source)), str(IPv4Address(local))
    if port != "22":
        sys.exit("the released runtime requires direct SSH on TCP 22")
    if any(Path(path).exists() for path in ("/etc/kubernetes/admin.conf", "/var/lib/kubelet/config.yaml",
                                           "/etc/systemd/system/byoh-hostagent.service")):
        sys.exit("existing Kubernetes or BYOH state found; verify host ownership separately")
    user_policy, _, user_paths = sshd_policy(user, source, local, port)
    root_policy, options, root_paths = sshd_policy("root", source, local, port)
    root_login = options.get("permitrootlogin")
    key_only = (root_login in ("prohibit-password", "without-password")
                or (root_login == "yes" and options.get("passwordauthentication") == "no"
                    and options.get("kbdinteractiveauthentication") == "no"))
    if (not key_only or options.get("pubkeyauthentication") != "yes"
            or options.get("authenticationmethods") not in ("any", "publickey")
            or options.get("forcecommand") != "none"
            or any(name in options for name in ("allowusers", "denyusers", "allowgroups", "denygroups"))):
        sys.exit(f"effective root SSH policy ({root_login}) requires administrator review; no policy override")

    account = pwd.getpwnam(user)
    home = Path(account.pw_dir)
    trusted_directory(home, account.pw_uid)
    trusted_directory(home / ".ssh", account.pw_uid)
    key = public_key.encode("ascii")
    blob = key.split()[1]
    authorized = []
    for path in user_paths:
        for line in (key_file(home / path, account.pw_uid) or b"").splitlines():
            if not line.lstrip().startswith(b"#") and blob in line.split():
                authorized.append(line.split()[:2])
    if authorized != [key.split()]:
        sys.exit("login key has restrictions or ambiguous authorization; contact the host administrator")

    root_home = Path("/root")
    trusted_directory(root_home, 0)
    if os.path.lexists(root_home / ".ssh"):
        trusted_directory(root_home / ".ssh", 0)
    files = [key_file(root_home / path, 0) for path in root_paths]
    if any(blob in line.split() for data in files if data for line in data.splitlines()
           if not line.lstrip().startswith(b"#")):
        sys.exit("the login key already occurs in a root authorization file; review its existing restrictions")

    line = f'restrict,from="{source}" {public_key} {marker}'.encode("ascii")
    snapshot = hashlib.sha256(repr((source, local, user_policy, root_policy, files, line)).encode()).hexdigest()
    if action == "apply":
        if expected != snapshot:
            sys.exit("SSH policy, source address or authorization changed after the plan")
        append_key(root_home / root_paths[0], files[0], line)
    print(json.dumps({"snapshot": snapshot, "source": source, "root_login": root_login}))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
