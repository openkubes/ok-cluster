#!/usr/bin/env python3
"""Operator artifacts of the BYOH runtime in a Universal Installer release.

Runs with the packaged CPython of the runtime tree and reuses OKLab's own pins
and verification code (lib/workspace_tools.py, lib/<bundle>.py verify); it adds
no new trust decision of its own.

  operator_artifacts.py collect RUNTIME [BUNDLES_DIR]
      Producer side (network). Into RUNTIME/artifacts: the operator tool archives
      of this platform exactly as OKLab `make init` would download them, accepted
      only through OKLab's stage_tool (archive digest and binary digest from
      scripts/mgmt/tools.env); the hash-locked wheels of lib/requirements.lock;
      and, if BUNDLES_DIR holds them, the frozen BYOH bundles, accepted only by
      OKLab's offline `verify LOCK DIR`. Writes RUNTIME/ok-runtime.json.

  operator_artifacts.py check RUNTIME [--require-complete]
      Operator side (no network, no development tools). Re-verifies every packaged
      artifact with the same OKLab code: tools through stage_tool, the Python
      environment through stage_venv/verify_venv with pip restricted to the
      packaged wheels, bundles through their offline verify. Reports the
      components that are still missing upstream.
"""
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FORMAT = "ok-installer-runtime/v1"

# Frozen bundles a BYOH installation reads from mgmt/artifacts/<lock stem> (lib/day0.py bundle()).
BUNDLES = (("CAPI_LOCK", "capi_bundle"), ("BYOH_LOCK", "byoh_bundle"), ("BYOH_AGENT_LOCK", "byoh_agent"),
           ("INPLACE_GUARD_LOCK", "inplace_bundle"), ("KCP_A1_LOCK", "kcp_bundle"))

# Upstream work that has to land before the runtime can be complete. Kept in step with
# docs/byoh-runtime-packaging.md (dependency register).
DEPENDENCIES = {
    "CAPI_LOCK": "D-3: frozen CAPI bundle as producer input (BUNDLES_DIR, accepted by OKLab capi_bundle verify)",
    "KCP_A1_LOCK": "D-11: frozen KCP A1 bundle verified by OKLab kcp_bundle",
    "BYOH_LOCK": "D-1: signed BYOH controller release (ok-baremetal-byoh PR #48) or frozen byoh_bundle",
    "BYOH_AGENT_LOCK": "D-1: signed BYOH host agent release (ok-baremetal-byoh PR #48) or frozen byoh_agent",
    "INPLACE_GUARD_LOCK": "D-4: frozen Guard and Extension render inputs (OKLab inplace_bundle freeze)",
    "MAKE_INIT_TOOLS": "D-2: OKLab make init reads tool archives from the release",
    "DAY0_RELEASE": "D-5: OKLab authenticates the installer handoff for source integrity",
}


class Stop(Exception):
    pass


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def oklab_tools(runtime):
    """OKLab's workspace_tools module from the runtime's OKLab tree."""
    lib = str(runtime / "oklab/lib")
    if lib not in sys.path:
        sys.path.insert(0, lib)
    import workspace_tools  # noqa: E402  (OKLab, pinned commit)
    if Path(workspace_tools.__file__).resolve().parent != (runtime / "oklab/lib").resolve():
        raise Stop("workspace_tools was not loaded from the runtime's OKLab tree")
    return workspace_tools


def platform_name():
    system = {"darwin": "darwin", "linux": "linux"}[sys.platform]
    machine = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64", "amd64": "amd64"}[platform.machine().lower()]
    return f"{system}/{machine}"


def archive_name(url):
    return url.rsplit("/", 1)[1]


def stage_tools(runtime, fetch):
    """Every operator tool of this platform through OKLab's own stage_tool; returns component records."""
    wt = oklab_tools(runtime)
    records = []
    with tempfile.TemporaryDirectory() as staging:
        for name, pin in wt.tool_pins().items():
            url, algorithm, expected, member, binary = pin
            data = fetch(url)
            wt.stage_tool(Path(staging), name, pin, fetch=lambda _url, data=data: data)   # raises Stop on any mismatch
            records.append({"name": name, "kind": "operator-tool", "path": f"artifacts/tools/{archive_name(url)}",
                            "source": url, "archive": f"{algorithm}:{expected}", "binary": f"sha256:{binary}",
                            "member": member, "pins": "oklab:scripts/mgmt/tools.env", "data": data})
    return records


def lock_pin(runtime, key):
    tools = oklab_tools(runtime).tools_env()
    lock = runtime / "oklab/scripts/mgmt" / tools[key]
    if sha256(lock) != tools[key + "_SHA256"]:
        raise Stop(f"{tools[key]} differs from its tools.env digest")
    return lock


def supports_release_mode(runtime):
    module = runtime / "oklab/lib/release_runtime.py"
    if not module.is_file():
        return False
    oklab_tools(runtime)
    import release_runtime
    if Path(release_runtime.__file__).resolve() != module:
        raise Stop("release_runtime was not loaded from the runtime's OKLab tree")
    return release_runtime.RELEASE_PROTOCOL == "oklab-verified-installer/v1"


def verify_bundle(runtime, key, helper, directory):
    lock = lock_pin(runtime, key)
    if key == "INPLACE_GUARD_LOCK":
        args = ["verify-frozen", str(lock), str(lock_pin(runtime, "INPLACE_EXTENSION_LOCK"))]
    else:
        args = ["verify", str(lock)]
    result = subprocess.run([sys.executable, "-I", "-B", "-X", "pycache_prefix=/dev/null",
                             str(runtime / "oklab/lib" / f"{helper}.py"), *args, str(directory)],
                            capture_output=True, text=True)
    if result.returncode:
        raise Stop(f"{helper} verify {lock.name}: {(result.stderr or result.stdout).strip()}")
    return lock


def upgrade_tools(runtime):
    module = runtime / "oklab/lib/upgrade_runtime_tools.py"
    if not module.is_file():
        return None   # previously released source trees have no direct-upgrade tools
    oklab_tools(runtime)
    import upgrade_runtime_tools
    if Path(upgrade_runtime_tools.__file__).resolve() != module:
        raise Stop("upgrade runtime tools were not loaded from the runtime's OKLab tree")
    return upgrade_runtime_tools


def collect(runtime, bundles=None):
    runtime = runtime.resolve()
    artifacts = runtime / "artifacts"
    (artifacts / "tools").mkdir(parents=True)
    wt = oklab_tools(runtime)
    components = []
    for record in stage_tools(runtime, wt.download):
        data = record.pop("data")
        (runtime / record["path"]).write_bytes(data)
        components.append(record)
    upgrade = upgrade_tools(runtime)
    if upgrade is not None:
        components.extend(upgrade.stage_tools(runtime / upgrade.DIRECTORY))

    wheels = artifacts / "python/wheels"
    wheels.mkdir(parents=True)
    subprocess.run([sys.executable, "-I", "-m", "pip", "download", "--quiet", "--disable-pip-version-check",
                    "--no-cache-dir", "--only-binary", ":all:", "--no-deps", "--require-hashes",
                    "-r", str(runtime / "oklab/lib/requirements.lock"), "-d", str(wheels)], check=True)
    for wheel in sorted(wheels.iterdir()):
        components.append({"name": wheel.name, "kind": "python-wheel", "path": f"artifacts/python/wheels/{wheel.name}",
                           "sha256": sha256(wheel), "pins": "oklab:lib/requirements.lock"})

    missing = []
    for key, helper in BUNDLES:
        stem = Path(wt.tools_env()[key]).stem
        source = Path(bundles) / stem if bundles else None
        if source is None or not source.is_dir():
            missing.append({"component": key, "lock": f"{stem}.lock", "dependency": DEPENDENCIES[key]})
            continue
        lock = verify_bundle(runtime, key, helper, source)
        target = artifacts / "byoh" / stem
        shutil.copytree(source, target, symlinks=True)
        verify_bundle(runtime, key, helper, target)
        verification = "verify-frozen" if key == "INPLACE_GUARD_LOCK" else "verify"
        component = {"name": stem, "kind": "byoh-bundle", "path": f"artifacts/byoh/{stem}",
                     "lock": f"oklab:scripts/mgmt/{lock.name}", "lockSha256": sha256(lock),
                     "verifiedBy": f"oklab:lib/{helper}.py {verification}"}
        if key == "INPLACE_GUARD_LOCK":
            extension = lock_pin(runtime, "INPLACE_EXTENSION_LOCK")
            component.update(extensionLock=f"oklab:scripts/mgmt/{extension.name}", extensionLockSha256=sha256(extension))
        components.append(component)
    if not supports_release_mode(runtime):
        for key in ("MAKE_INIT_TOOLS", "DAY0_RELEASE"):
            missing.append({"component": key, "dependency": DEPENDENCIES[key]})

    commit = (runtime / "oklab/.oklab-commit").read_text().strip()
    manifest = {
        "format": FORMAT,
        "platform": platform_name(),
        "oklabCommit": commit,
        "python": platform.python_version(),
        "make": subprocess.run([str(runtime / "bin/make"), "--version"], capture_output=True,
                               text=True, check=True).stdout.splitlines()[0],
        "components": components,
        "osPrerequisites": ["sh", "bash", "ssh", "ssh-keygen", "scp", "openssl"],
        "missing": missing,
        "complete": not missing,
    }
    (runtime / "ok-runtime.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    return manifest


def check(runtime, require_complete=False):
    runtime = runtime.resolve()
    manifest = json.loads((runtime / "ok-runtime.json").read_text())
    if manifest.get("format") != FORMAT or manifest.get("platform") != platform_name():
        raise Stop(f"runtime manifest is not {FORMAT} for {platform_name()}")
    wt = oklab_tools(runtime)
    if (runtime / "oklab/.oklab-commit").read_text().strip() != manifest["oklabCommit"]:
        raise Stop("runtime OKLab tree differs from its manifest")

    tools = {c["source"]: c for c in manifest["components"] if c["kind"] == "operator-tool"}
    def from_release(url):
        if url not in tools:
            raise Stop(f"the release has no archive for {url}")
        return (runtime / tools[url]["path"]).read_bytes()
    staged = stage_tools(runtime, from_release)
    print(f"  tools     {', '.join(r['name'] for r in staged)}: accepted by OKLab stage_tool (tools.env pins)")
    upgrade = upgrade_tools(runtime)
    if upgrade is not None:
        checked = upgrade.verify_tools(runtime / upgrade.DIRECTORY)
        if [c for c in manifest["components"] if c["kind"] == "upgrade-tool"] != checked:
            raise Stop("the direct upgrade tools differ from the runtime manifest")
        print(f"  upgrade   {', '.join(c['name'] for c in checked)}: verified against OKLab pins")

    # OKLab's own venv build, with pip limited to the packaged wheels (no index, no network).
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "workspace"
        home.mkdir(mode=0o700)
        staging = Path(tmp) / "staging"
        staging.mkdir(mode=0o700)
        base = str(runtime / "python/bin/python3")
        if supports_release_mode(runtime):
            built = wt.stage_venv(home, staging, base=base, wheels=runtime / "artifacts/python/wheels")
            wt.verify_venv(home, built, expected_base=base)
        else:
            os.environ.update(PIP_NO_INDEX="1", PIP_FIND_LINKS=str(runtime / "artifacts/python/wheels"),
                              PIP_NO_CACHE_DIR="1")
            built = wt.stage_venv(home, staging, base=base)
            wt.verify_venv(home, built)
        version = subprocess.run([str(built / "bin/python"), "-I", "-B", "-c", "import yaml; print(yaml.__version__)"],
                                 capture_output=True, text=True, check=True).stdout.strip()
    print(f"  python    OKLab stage_venv + verify_venv offline from packaged wheels (PyYAML {version})")

    seen_bundles = set()
    expected_bundles = {Path(wt.tools_env()[key]).stem: (key, helper) for key, helper in BUNDLES}
    for c in manifest["components"]:
        if c["kind"] == "byoh-bundle":
            name = c["name"]
            if name in seen_bundles or name not in expected_bundles or c["path"] != f"artifacts/byoh/{name}":
                raise Stop(f"duplicate or unexpected runtime bundle: {name}")
            key, helper = expected_bundles[name]
            verify_bundle(runtime, key, helper, runtime / c["path"])
            seen_bundles.add(name)
            print(f"  bundle    {c['name']}: OKLab offline verify")
    if manifest["complete"] and (seen_bundles != expected_bundles.keys() or manifest["missing"]
                                 or not supports_release_mode(runtime)):
        raise Stop("runtime manifest marked complete without all required bundle proofs")
    for m in manifest["missing"]:
        print(f"  MISSING   {m['component']}: {m['dependency']}")
    state = "COMPLETE" if manifest["complete"] else f"INCOMPLETE ({len(manifest['missing'])} upstream dependencies)"
    print(f"BYOH RUNTIME {state}")
    if require_complete and not manifest["complete"]:
        raise Stop("the BYOH runtime is not complete")


def main(argv):
    try:
        if len(argv) in (2, 3) and argv[0] == "collect":
            collect(Path(argv[1]), argv[2] if len(argv) == 3 else None)
        elif argv[:1] == ["check"] and len(argv) in (2, 3) and argv[2:] in ([], ["--require-complete"]):
            check(Path(argv[1]), argv[2:] == ["--require-complete"])
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except Exception as error:   # OKLab's Stop types, OSError, CalledProcessError
        print(f"STOP: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
