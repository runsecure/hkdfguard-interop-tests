"""The Linux half of a pipeline release: runs hkdfguard-pipeline for one request read as JSON from
standard input, and writes the result as JSON to standard output. scripts/linux_pipeline.py runs it, on
this host or in the container pipeline/Dockerfile builds, so it uses only the standard library and
needs no mount: everything it is given and everything it makes goes through the two streams.

A release, as a pipeline's steps make one:

    hkdfguard-pipeline start    an agent generates the DEK in protected memory
    hkdfguard-pipeline encrypt  once per value, bound to its name, stamped with the key version
    hkdfguard-pipeline export   one signed envelope per host, or the DEK in plaintext

Requests: {"action": "release", "service", "algorithm", "keyVersion", "values": [{"name", "plaintext"}],
and either "hosts": [{"name", "key", "fingerprint"}], "signerKey" and "expiresIn", or neither for a
plaintext export}; or {"action": "signer-key"}, which makes an ML-DSA-87 test signer. Binary fields are
base64.
"""

import base64
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

PIPELINE = os.environ.get("HKDFGUARD_PIPELINE") or "hkdfguard-pipeline"
CLI = os.environ.get("HKDFGUARD_LINUX_CLI") or "hkdfguard"


def run(command: list, stdin: bytes = b"", env: dict | None = None) -> bytes:
    result = subprocess.run([str(c) for c in command], input=stdin, env=env, capture_output=True)
    if result.returncode != 0:
        # Its standard output is never shown: export's can hold the DEK.
        sys.exit(f"{Path(command[0]).name} {command[1]}: exit {result.returncode}: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def encode(path: Path) -> str:
    return base64.b64encode(path.read_bytes()).decode("ascii")


def signer_key(folder: Path) -> dict:
    private, public = folder / "signer.key", folder / "signer.pub"
    run([CLI, "signer-key", "create", "--private-key-out", private, "--public-key-out", public])
    return {"privateKey": encode(private), "publicKey": encode(public)}


def release(request: dict, folder: Path) -> dict:
    hosts = request.get("hosts")
    start = [PIPELINE, "start", "--service-name", request["service"], "--export", "sealed" if hosts else "plain",
             "--agent-dir", folder, "--ttl", "5m"]
    export = [PIPELINE, "export", "--out", folder / "out"]
    if hosts:
        toml = []
        for i, host in enumerate(hosts):
            (folder / f"{i}.ek").write_bytes(base64.b64decode(host["key"]))
            # JSON's string syntax is TOML's, for these names.
            toml.append(f"[[hosts]]\nname = {json.dumps(host['name'])}\nencapsulation_key = \"{i}.ek\"\n"
                        f"fingerprint = {json.dumps(host['fingerprint'])}\n")
        (folder / "hosts.toml").write_text("\n".join(toml))
        (folder / "signer.key").write_bytes(base64.b64decode(request["signerKey"]))
        start += ["--hosts", folder / "hosts.toml"]
        export += ["--sign-key", folder / "signer.key", "--expires-in", request["expiresIn"]]
    else:
        export += ["--plain-dek-stdout"]

    variable, _, socket = run(start).decode().strip().partition("=")
    env = {**os.environ, variable: socket}
    exported = False
    try:
        values = [run([PIPELINE, "encrypt", "--secret-name", v["name"], "--algorithm", request["algorithm"],
                       "--key-version", request["keyVersion"], "--value-stdin"], v["plaintext"].encode(), env).decode().strip()
                  for v in request["values"]]
        printed = run(export, env=env)
        exported = True
    finally:
        if not exported:
            subprocess.run([PIPELINE, "stop"], env=env, capture_output=True)
    if hosts:
        return {"values": values, "envelopes": {h["name"]: encode(folder / "out" / "hosts" / h["name"] / "dek.envelope") for h in hosts}}
    return {"values": values, "dek": printed.decode("ascii")}


def main() -> None:
    os.umask(0o077)
    request = json.load(sys.stdin)
    # A folder only this user can change, all the way up, as the agent requires: never /tmp.
    base = os.environ.get("XDG_RUNTIME_DIR")
    if not base:
        sys.exit("XDG_RUNTIME_DIR is not set; set it to a private folder")
    with tempfile.TemporaryDirectory(prefix="interop-", dir=base) as folder:
        action = {"signer-key": lambda: signer_key(Path(folder)), "release": lambda: release(request, Path(folder))}[request["action"]]
        json.dump(action(), sys.stdout)


main()
