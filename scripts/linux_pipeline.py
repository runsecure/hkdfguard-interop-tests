#!/usr/bin/env python3
"""Releases made by hkdfguard-native-linux's hkdfguard-pipeline, for the matrix's pipeline-plain and
pipeline-sealed producers. A pipeline runs on Linux whatever its hosts run, so the tool runs here if
this is Linux and it is installed, and otherwise in a container built from the sibling checkout.

Standard library only. run_matrix.py uses it as a module; two steps are commands of their own:

    python scripts/linux_pipeline.py setup     # once per host: a test signer, this host's delivery key,
                                               # and the policy an administrator must install
    python scripts/linux_pipeline.py seal ...  # in CI: seal for a host elsewhere, whose matrix then
                                               # imports the releases with run_matrix.py --sealed
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures" / "secrets.json"
SEAL = ROOT / "pipeline" / "seal.py"
IMAGE = "hkdfguard-interop-pipeline"
ENVELOPE = "dek.envelope"
HOST = "interop"  # the name the host has in the pipeline's hosts file
WINDOWS = sys.platform == "win32"
ALGORITHMS = ["aesgcm256", "chachapoly"]
DEFAULT_SERVICE = "com.hkdfguard.integration.test.221"


def runs_here() -> bool:
    """Whether the tool runs on this host: Linux with hkdfguard-pipeline on PATH or named by
    HKDFGUARD_PIPELINE."""
    return sys.platform.startswith("linux") and shutil.which(os.environ.get("HKDFGUARD_PIPELINE") or "hkdfguard-pipeline") is not None


def unavailable() -> str | None:
    """Why no release can be made here, or None."""
    if runs_here():
        return None
    docker = shutil.which("docker")
    if docker is None:
        return "hkdfguard-pipeline runs on Linux only, and docker is not on PATH"
    if subprocess.run([docker, "info"], capture_output=True).returncode != 0:
        return "hkdfguard-pipeline runs on Linux only, and docker is not running"
    return None


def build(repos: Path) -> None:
    """Builds the container's image, unless the tool runs on this host."""
    if runs_here():
        return
    source = repos / "hkdfguard-native-linux"
    command = [shutil.which("docker") or "docker", "build", "-q", "-f", str(ROOT / "pipeline" / "Dockerfile"), "-t", IMAGE, str(source)]
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if result.returncode != 0:
        sys.exit(f"building the {IMAGE} image failed:\n{result.stdout}{result.stderr}")


def request(body: dict) -> dict:
    """Runs pipeline/seal.py on one request. The container gets no network, no mount and no
    capability, and a private folder in memory; the request and the result go through its streams."""
    if runs_here():
        command = [sys.executable, str(SEAL)]
    else:
        command = [shutil.which("docker") or "docker", "run", "--rm", "-i", "--init", "--network", "none", "--read-only",
                   "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--ulimit", "memlock=67108864:67108864",
                   "--tmpfs", "/run/pipeline:mode=0700,uid=65534,gid=65534,noexec,nosuid", "--env", "XDG_RUNTIME_DIR=/run/pipeline",
                   IMAGE, "python3", "-c", SEAL.read_text(encoding="utf-8")]
    result = subprocess.run(command, input=json.dumps(body), capture_output=True, text=True, encoding="utf-8", errors="replace")
    if result.returncode != 0:
        # Not its standard output, which is the result: a plaintext export's holds the DEK.
        raise RuntimeError(f"the Linux pipeline failed: {result.stderr.strip() or f'exit {result.returncode}'}")
    return json.loads(result.stdout)


def write(path: Path, data: bytes) -> None:
    """Writes a new file only this account can read (on Windows, with its folder's ACL)."""
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600), "wb") as f:
        f.write(data)


def make_release(folder: Path, service: str, algorithm: str, sealed_for: dict | None = None) -> str | None:
    """Makes a release of the fixtures in `folder`, laid out as every driver's is (README, "The driver
    contract"), all but dek.wrapped: the key file is made on the host, from what this leaves there.
    `sealed_for` is {"key", "fingerprint", "signerKey", "expiresIn"} for a signed envelope, written as
    dek.envelope. Without it the plaintext DEK is returned, as the tool printed it, and never written."""
    fixtures = json.loads(FIXTURES.read_text(encoding="utf-8"))
    plaintexts = {s["identifier"]: s["plaintext"] for s in fixtures["secrets"]}
    files = [f for f in fixtures["files"] if not f.get("empty") and not f.get("copyOf")]
    entries = fixtures["pipeline"]["secrets"]
    values = ([{"name": s["identifier"], "plaintext": s["plaintext"]} for s in fixtures["secrets"]]
              + [{"name": f["name"], "plaintext": plaintexts[f["plaintextOf"]] if f.get("plaintextOf") else f["plaintext"]} for f in files]
              + [{"name": s["fileName"], "plaintext": s["plaintext"]} for s in entries])
    body = {"action": "release", "service": service, "algorithm": algorithm, "keyVersion": fixtures["keyVersion"], "values": values}
    if sealed_for:
        body |= {"hosts": [{"name": HOST, "key": sealed_for["key"], "fingerprint": sealed_for["fingerprint"]}],
                 "signerKey": sealed_for["signerKey"], "expiresIn": sealed_for["expiresIn"]}
    result = request(body)
    encrypted = iter(result["values"])

    release = {"producer": "pipeline-sealed" if sealed_for else "pipeline-plain", "algorithm": algorithm, "service": service,
               "keyVersion": fixtures["keyVersion"], "values": {s["identifier"]: next(encrypted) for s in fixtures["secrets"]}}
    write(folder / "release.json", json.dumps(release, indent=2, ensure_ascii=False).encode())

    private = {} if WINDOWS else {"mode": 0o700}
    secrets = folder / "secrets"
    secrets.mkdir(**private)
    written: dict[str, bytes] = {}
    for f in fixtures["files"]:
        if f.get("empty"):
            written[f["name"]] = b""
        elif f.get("copyOf"):
            written[f["name"]] = written[f["copyOf"]]
        else:
            written[f["name"]] = next(encrypted).encode("ascii") + (b"\n" if f.get("trailingNewline") else b"")
        write(secrets / f["name"], written[f["name"]])

    # The secrets pipeline's files. A pipeline using the tool lays these out itself, as this does.
    pipeline = folder / "pipeline"
    (pipeline / "files").mkdir(parents=True, **private)
    members = {s["fileName"]: next(encrypted) for s in entries}
    document = json.dumps(dict(sorted(members.items())), indent=2).encode("ascii")
    write(pipeline / "secrets.json", document)
    write(pipeline / "secrets.stream.json", document)
    write(pipeline / "secrets.empty.json", b"{}")
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, value in sorted(members.items()):
            write(pipeline / "files" / name, value.encode("ascii"))
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(value), 0o600
            tar.addfile(entry, io.BytesIO(value.encode("ascii")))
    write(pipeline / "secrets.tar", archive.getvalue())

    if sealed_for:
        write(folder / ENVELOPE, base64.b64decode(result["envelopes"][HOST]))
        return None
    return result["dek"]


# --- The host's side ------------------------------------------------------------------------------


def state_folder() -> Path:
    """Where this account keeps the test signer: a private folder, outside every checkout."""
    if WINDOWS:
        return Path(os.environ["LOCALAPPDATA"], "hkdfguard-interop")
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "hkdfguard-interop"


def delivery_key(cli: str, service: str) -> dict | None:
    """The host's delivery key, {"key", "fingerprint"}, or None if the service has none here."""
    with tempfile.TemporaryDirectory(prefix="hkdfguard-interop-") as folder:
        path = Path(os.path.realpath(folder), "delivery.ek")
        result = subprocess.run([cli, "delivery-key", "show", "--service-name", service, "--public-key-out", str(path)], capture_output=True)
        if result.returncode != 0:
            return None
        key = path.read_bytes()
    return {"key": base64.b64encode(key).decode("ascii"), "fingerprint": hashlib.sha256(key).hexdigest()}


def seal_settings(cli: str, service: str) -> dict | str:
    """What make_release needs to seal for this host, or why it can't."""
    signer = state_folder() / "signer.key"
    if not signer.is_file():
        return "there is no test signer: run scripts/linux_pipeline.py setup"
    key = delivery_key(cli, service)
    if key is None:
        return f"{service} has no delivery key here: run scripts/linux_pipeline.py setup"
    return {**key, "signerKey": base64.b64encode(signer.read_bytes()).decode("ascii"), "expiresIn": "10m"}


def policy_text(service: str, fingerprint: str) -> str:
    if WINDOWS:
        return ("In an elevated prompt:\n\n"
                rf"  reg add HKLM\Software\Policies\HkdfGuard\PinnedSigners /v {service} /t REG_MULTI_SZ /d {fingerprint} /f")
    if sys.platform == "darwin":
        return f"""If this Mac has a policy, add the DeliveryPinnedSigners entry below to it, and ~/.hkdfguard to its
KeyFileRoots. If it has none, this is a whole one, for
/Library/Application Support/HkdfGuard/policy.plist (root:wheel 0644). With a policy the Mac is in
production mode; services it doesn't list under MachineServices stay user-scoped.

<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>KeyFileRoots</key>
  <array>
    <string>/Library/Application Support/HkdfGuard/keys</string>
    <string>{Path.home() / ".hkdfguard"}</string>
  </array>
  <key>DeliveryPinnedSigners</key>
  <dict>
    <key>{service}</key>
    <array><string>{fingerprint}</string></array>
  </dict>
</dict>
</plist>"""
    return f"""In /etc/hkdfguard/policy.toml, as root:

[delivery.pinned_signers]
"{service}" = ["{fingerprint}"]"""


def setup(args: argparse.Namespace) -> int:
    folder = state_folder()
    private, public = folder / "signer.key", folder / "signer.pub"
    if not private.is_file():
        if reason := unavailable():
            sys.exit(reason)
        build(args.repos.resolve())
        made = request({"action": "signer-key"})
        folder.mkdir(parents=True, exist_ok=True, **({} if WINDOWS else {"mode": 0o700}))
        write(private, base64.b64decode(made["privateKey"]))
        public.unlink(missing_ok=True)
        write(public, base64.b64decode(made["publicKey"]))
        print(f"made a test signer in {folder}")
    fingerprint = hashlib.sha256(public.read_bytes()).hexdigest()

    key = delivery_key(args.cli, args.service)
    if key is None:
        path = folder / f"{args.service}.ek"
        path.unlink(missing_ok=True)
        result = subprocess.run([args.cli, "delivery-key", "create", "--service-name", args.service, "--public-key-out", str(path)],
                                capture_output=True, text=True, errors="replace")
        if result.returncode != 0:
            sys.exit(f"could not make the delivery key (on Linux and Windows, run setup as an administrator, or run "
                     f"hkdfguard delivery-key create as one):\n{result.stderr.strip()}")
        key = delivery_key(args.cli, args.service)
        if key is None:
            sys.exit("the delivery key was made but can't be read")
    print(f"delivery key of {args.service}: {key['fingerprint']}")
    print(f"test signer: {fingerprint}\n\nAn administrator pins the signer in this host's policy, once. {policy_text(args.service, fingerprint)}")
    return 0


def seal(args: argparse.Namespace) -> int:
    key = args.host_key.read_bytes()
    if hashlib.sha256(key).hexdigest() != args.host_fingerprint.lower():
        sys.exit(f"{args.host_key} is not the delivery key with fingerprint {args.host_fingerprint}")
    if reason := unavailable():
        sys.exit(reason)
    build(args.repos.resolve())
    settings = {"key": base64.b64encode(key).decode("ascii"), "fingerprint": args.host_fingerprint.lower(),
                "signerKey": base64.b64encode(args.signer_key.read_bytes()).decode("ascii"), "expiresIn": args.expires_in}
    for algorithm in ALGORITHMS:
        folder = args.out / algorithm
        folder.mkdir(parents=True)
        make_release(folder, args.service, algorithm, settings)
        print(f"sealed {folder}")
    return 0


def main() -> int:
    from run_matrix import default_cli

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, body, text in [("setup", setup, "prepare this host to receive sealed releases"),
                             ("seal", seal, "make sealed releases for a host elsewhere")]:
        command = commands.add_parser(name, help=text)
        command.set_defaults(body=body)
        command.add_argument("--service", default=os.environ.get("HKDFGUARD_TEST_SERVICE") or DEFAULT_SERVICE)
        command.add_argument("--repos", type=Path, default=ROOT.parent, help="the folder holding the hkdfguard-native-linux checkout")
        if name == "setup":
            command.add_argument("--cli", default=os.environ.get("HKDFGUARD_CLI") or default_cli(), help="the native hkdfguard tool")
        else:
            command.add_argument("--host-key", type=Path, required=True, help="the host's delivery public key (delivery-key show)")
            command.add_argument("--host-fingerprint", required=True, help="its fingerprint, from a channel other than the file's")
            command.add_argument("--signer-key", type=Path, required=True, help="the test signer's private key")
            command.add_argument("--expires-in", default="1h", help="the envelopes' lifetime (default: %(default)s)")
            command.add_argument("--out", type=Path, required=True, help="a new folder for the releases")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,128}", args.service):
        parser.error("--service is not a service name")
    return args.body(args)


if __name__ == "__main__":
    sys.exit(main())
