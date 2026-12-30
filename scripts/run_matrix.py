#!/usr/bin/env python3
"""Runs the HkdfGuard interop matrix on this host: builds every driver, has each producer write a
release (pipeline-encrypted secrets plus a key file the native tool wraps) for each AEAD algorithm,
then has every consumer read every release with its own port. Two more producers are Linux's
hkdfguard-pipeline, whose DEK this host's native tool imports: in plaintext (pipeline-plain), and in a
signed envelope sealed to this host (pipeline-sealed). One more consumer is the native tool's own
decrypt command (native). Each language's consumer also reads each
configured remote secret store through its own port of that store's cache. Prints a producer x
consumer grid per algorithm, an algorithm x producer grid checking that every producer lays out its
secrets pipeline JSON byte for byte as the .NET port does, a store x consumer grid for the caches, and
exits non-zero if any cell fails.

Standard library only, so it runs before any driver's dependencies are installed:

    python scripts/run_matrix.py                 # build, then run both algorithms and every configured cache
    python scripts/run_matrix.py --skip-build    # reuse the last build
    python scripts/run_matrix.py --producers go --consumers dotnet,java
    python scripts/run_matrix.py --producers pipeline-plain,pipeline-sealed --consumers native
    python scripts/run_matrix.py --algorithms chachapoly --settings ../hkdfguard-dotnet/aws.runsettings

It needs the native package, the service's KEK provisioned on this host and, on Linux and Windows, the
folder the ports' provisioning scripts make for test key files; the caches need the HKDFGUARD_TEST_*
settings each port's own integration tests read (see the README).
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
import xml.etree.ElementTree as ElementTree
from dataclasses import dataclass
from pathlib import Path

import linux_pipeline

ROOT = Path(__file__).resolve().parent.parent
DRIVERS = ROOT / "drivers"
JAVA_BUILD = DRIVERS / "java" / "target" / "matrix"  # apart from target/classes, which an editor may compile into
FIXTURES = ROOT / "fixtures" / "secrets.json"
DEFAULT_SERVICE = "com.hkdfguard.integration.test.221"  # the test KEK every port's provisioning script creates
PRODUCERS = ["dotnet", "go", "java", "node", "python"]
CONSUMERS = ["dotnet", "go", "java", "node", "python"]
PIPELINES = ["pipeline-plain", "pipeline-sealed"]  # releases of Linux's hkdfguard-pipeline, imported here
NATIVE = "native"  # the native tool's decrypt command, as a consumer
WINDOWS = sys.platform == "win32"

# The AEAD algorithms a release's DEK may be used with, by the native tool's names for them.
ALGORITHMS = ["aesgcm256", "chachapoly"]

# Each remote secret cache, and its settings. The expected JSON is required: a cache read is only
# checked against what the store is known to hold, never just for being non-empty.
CACHES: dict[str, list[str]] = {
    "awssecretsmanager": ["HKDFGUARD_TEST_AWS_SECRET_NAME", "HKDFGUARD_TEST_AWS_SECRET_JSON"],
    "azurekeyvault": ["HKDFGUARD_TEST_AZURE_SECRET_ID", "HKDFGUARD_TEST_AZURE_SECRET_JSON"],
    "googlesecretmanager": ["HKDFGUARD_TEST_GOOGLE_SECRET_NAME", "HKDFGUARD_TEST_GOOGLE_SECRET_JSON"],
    "hashicorpvault": ["HKDFGUARD_TEST_VAULT_SECRET_NAME", "HKDFGUARD_TEST_VAULT_SECRET_JSON", "HKDFGUARD_TEST_VAULT_TOKEN"],
}


# A value in a producer's secrets pipeline JSON, masked before its layout is compared, since every
# producer's ciphertext differs.
ENCRYPTED_VALUE = re.compile(r'"(enc::v[0-9]+::)[A-Za-z0-9+/]*=*"')


@dataclass
class Cell:
    ok: bool
    summary: str
    output: str


def tool(name: str) -> str:
    """The full path of a command on PATH (npm and mvnw are .cmd scripts on Windows)."""
    found = shutil.which(name)
    if found is None:
        sys.exit(f"{name} is not on PATH")
    return found


def java() -> str:
    home = os.environ.get("JAVA_HOME")
    return str(Path(home, "bin", "java")) if home else tool("java")


def default_cli() -> str:
    if WINDOWS:
        return r"C:\Program Files\HkdfGuard\v1\hkdfguard.exe"
    return shutil.which("hkdfguard") or "/usr/bin/hkdfguard"


def read_settings(path: Path) -> dict[str, str]:
    """The HKDFGUARD_TEST_* (and AWS_PROFILE/AWS_REGION) settings in a .NET runsettings file or a
    NAME=value properties file - the files each port's integration tests already read - so the
    matrix reuses them rather than asking for the same values again."""
    text = path.read_text(encoding="utf-8-sig")
    if text.lstrip().startswith("<"):
        variables = ElementTree.fromstring(text).find("./RunConfiguration/EnvironmentVariables")
        found = {e.tag: (e.text or "").strip() for e in (variables if variables is not None else [])}
    else:
        found = {}
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith(("#", "!")) and "=" in line:
                name, value = line.split("=", 1)
                found[name.strip()] = value.strip()
    return {k: v for k, v in found.items() if v and re.fullmatch(r"HKDFGUARD_TEST_\w+|AWS_PROFILE|AWS_REGION", k)}


def run(command: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")


def build(repos: Path, drivers: set[str]) -> None:
    """Builds each driver against the sibling checkouts in `repos`."""
    mvnw = repos / "hkdfguard-java" / ("mvnw.cmd" if WINDOWS else "mvnw")
    steps: dict[str, list[tuple[list[str], Path]]] = {
        "go": [([tool("go"), "build", "-o", str(DRIVERS / "go" / "bin" / ("interop.exe" if WINDOWS else "interop")), "."], DRIVERS / "go")],
        "node": [
            # A fresh checkout needs its workspace installed; an existing one is left as it is.
            *([] if (repos / "hkdfguard-node" / "node_modules").is_dir() else [([tool("npm"), "ci", "--no-audit", "--no-fund"], repos / "hkdfguard-node")]),
            ([tool("npm"), "run", "build"], repos / "hkdfguard-node"),
            # ci and --locked install exactly what the committed lockfiles pin, and fail if a lockfile
            # no longer matches its manifest, rather than resolving dependencies afresh.
            ([tool("npm"), "ci", "--no-audit", "--no-fund"], DRIVERS / "node"),
        ],
        "python": [([tool("uv"), "sync", "--locked", "--project", str(DRIVERS / "python")], ROOT)],
        "dotnet": [
            ([tool("dotnet"), "restore", str(DRIVERS / "dotnet" / "HkdfGuard.Interop.csproj"), "--locked-mode", "-v", "q"], ROOT),
            ([tool("dotnet"), "build", str(DRIVERS / "dotnet" / "HkdfGuard.Interop.csproj"), "--no-restore", "-c", "Release",
              "-o", str(DRIVERS / "dotnet" / "out"), "-nologo", "-v", "q"], ROOT),
        ],
        "java": [
            ([str(mvnw), "-q", "-B", "install", "-DskipTests"], repos / "hkdfguard-java"),
            ([str(mvnw), "-q", "-B", "-f", str(DRIVERS / "java" / "pom.xml"), f"-Ddriver.build.directory={JAVA_BUILD}", "package"], ROOT),
        ],
    }
    for driver in sorted(drivers):
        for command, cwd in steps[driver]:
            print(f"build {driver}: {Path(command[0]).stem} {' '.join(command[1:3])} (in {cwd.name})", flush=True)
            result = run(command, cwd)
            if result.returncode != 0:
                sys.exit(f"building the {driver} driver failed:\n{result.stdout}{result.stderr}")


def command_for(driver: str) -> list[str]:
    """How to invoke a driver; every driver takes the same arguments after this."""
    return {
        "go": [str(DRIVERS / "go" / "bin" / ("interop.exe" if WINDOWS else "interop"))],
        "node": [tool("node"), str(DRIVERS / "node" / "interop.cjs")],
        "python": [tool("uv"), "run", "--no-sync", "--project", str(DRIVERS / "python"), "python", str(DRIVERS / "python" / "interop.py")],
        "dotnet": [tool("dotnet"), str(DRIVERS / "dotnet" / "out" / "HkdfGuard.Interop.dll")],
        "java": [java(), "--enable-native-access=ALL-UNNAMED", "-cp",
                 os.pathsep.join([str(JAVA_BUILD / "classes"), str(JAVA_BUILD / "lib" / "*")]),
                 "io.github.runsecure.hkdfguard.interop.Main"],
    }[driver]


def long_path(path: str) -> str:
    """`path` with any 8.3 short name (RUNNER~1) expanded: the native library refuses a key file whose
    path holds one."""
    size = ctypes.windll.kernel32.GetLongPathNameW(path, None, 0)
    if size == 0:
        return path
    buffer = ctypes.create_unicode_buffer(size)
    ctypes.windll.kernel32.GetLongPathNameW(path, buffer, size)
    return buffer.value


def windows_key_file_root() -> Path:
    """The first folder the native library may read key files beneath: the machine policy's
    KeyRootPaths, or the library's default."""
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"Software\Policies\HkdfGuard", 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            value, _ = winreg.QueryValueEx(key, "KeyRootPaths")
    except FileNotFoundError:
        return Path(os.environ.get("SystemRoot", r"C:\Windows")).anchor / Path("HkdfGuardKeys")
    roots = [root for entry in value if (root := entry.strip().replace("/", "\\").rstrip("\\"))] if isinstance(value, list) else []
    if not roots:
        sys.exit(r"HKLM\Software\Policies\HkdfGuard\KeyRootPaths lists no folder, so the native library refuses every key file")
    return Path(roots[0])


def key_file_folder() -> Path:
    """The folder to make the releases in. The native library reads a key file, and the tool writes
    one, only beneath a key file root, so never the temp folder. On Linux and Windows only an
    administrator can write in a root, and every port's provisioning script makes the folder the ports'
    integration tests use, <root>/<user>-tests, for the account that runs them; this uses it too. On
    macOS the development root is the account's own ~/.hkdfguard."""
    if WINDOWS:
        return windows_key_file_root() / f"{getpass.getuser()}-tests"
    if sys.platform.startswith("linux"):
        return Path("/var/lib/hkdfguard/keys") / f"{getpass.getuser()}-tests"
    import pwd

    # The home folder of the user database, as the library reads it, not $HOME.
    folder = Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".hkdfguard" / "interop-tests"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    return folder


def work_directory(base: Path) -> Path:
    """A fresh folder in base for this run's releases. On Windows it is a plain mkdir, so it inherits
    base's ACL: tempfile.mkdtemp's 0o700 gives it an OWNER RIGHTS entry, which the ports' secrets file
    check refuses."""
    if WINDOWS:
        directory = Path(long_path(str(base))) / f"interop-{uuid.uuid4().hex}"
        directory.mkdir()
        return directory
    return Path(tempfile.mkdtemp(prefix="interop-", dir=base)).resolve()


def release_directory(work: Path, algorithm: str, producer: str) -> Path:
    """The folder one producer writes one algorithm's release to, made here so every producer gets
    the same permissions (see work_directory)."""
    directory = work / algorithm / producer
    directory.mkdir(parents=True, **({} if WINDOWS else {"mode": 0o700}))
    return directory


def invoke(driver: str, arguments: list[str], env: dict[str, str]) -> Cell:
    result = run(command_for(driver) + arguments, env=env)
    return Cell(result.returncode == 0, last_line(result), result.stdout + result.stderr)


def import_release(producer: str, directory: Path, algorithm: str, service: str, cli: str, sealed: dict | Path | None) -> Cell:
    """Makes the Linux pipeline's release in `directory` and has this host's native tool import and wrap
    its DEK, as a deployment would. A sealed one comes from `sealed`: a folder linux_pipeline.py seal
    filled elsewhere, or what to seal for this host with. First an altered copy of the envelope must be
    refused; afterwards the same envelope must be, as a replay."""
    key_file = directory / "dek.wrapped"
    wrap = [cli, "wrap", "-kf", str(key_file), "-sn", service]
    try:
        if producer == "pipeline-plain":
            dek = linux_pipeline.make_release(directory, service, algorithm)
            result = subprocess.run([*wrap, "--dek-stdin"], input=dek, capture_output=True, text=True, encoding="utf-8", errors="replace")
            if result.returncode != 0:
                return Cell(False, "FAIL wrap refused the plaintext DEK", result.stdout + result.stderr)
            return Cell(True, "OK wrapped the DEK the Linux pipeline exported", "")
        if isinstance(sealed, Path):
            shutil.copytree(sealed / algorithm, directory, dirs_exist_ok=True, copy_function=shutil.copyfile)
        else:
            linux_pipeline.make_release(directory, service, algorithm, sealed)
    except (OSError, RuntimeError) as e:
        return Cell(False, f"FAIL {type(e).__name__}: {e}", str(e))

    envelope = directory / linux_pipeline.ENVELOPE
    altered = directory / "altered.envelope"
    contents = bytearray(envelope.read_bytes())
    contents[len(contents) // 2] ^= 1
    linux_pipeline.write(altered, bytes(contents))
    # Each refusal must be for the envelope, by the reason every platform's tool prints: a wrap that
    # failed for anything else has shown nothing.
    refused = run([*wrap, "--dek-envelope-file", str(altered)])
    if "ENVELOPE_SIGNER_UNTRUSTED" in refused.stderr:
        return Cell(False, "FAIL this host's policy doesn't pin the test signer: see linux_pipeline.py setup", refused.stdout + refused.stderr)
    if refused.returncode == 0 or not re.search(r"ENVELOPE_(MALFORMED|SIGNATURE_INVALID|WRONG_\w+)", refused.stderr):
        return Cell(False, "FAIL an altered envelope was not refused as one", refused.stdout + refused.stderr)
    result = run([*wrap, "--dek-envelope-file", str(envelope)])
    if result.returncode != 0:
        return Cell(False, "FAIL wrap refused the envelope", result.stdout + result.stderr)
    replay = run([cli, "wrap", "-kf", str(directory / "replayed.wrapped"), "-sn", service, "--dek-envelope-file", str(envelope)])
    if replay.returncode == 0 or "ENVELOPE_REPLAYED" not in replay.stderr:
        return Cell(False, "FAIL the envelope was not refused as a replay", replay.stdout + replay.stderr)
    return Cell(True, "OK wrapped the DEK from the Linux pipeline's envelope; refused it altered and replayed", "")


def decrypt_natively(directory: Path, algorithm: str, service: str, cli: str) -> Cell:
    """Reads the release's values with the native tool's decrypt command: each under its key and every
    alsoReadAs name, and not under a mustNotReadAs name, another secret's, or with a bit flipped."""
    fixtures = json.loads(FIXTURES.read_text(encoding="utf-8"))
    values = json.loads((directory / "release.json").read_text(encoding="utf-8"))["values"]
    prefix = f"enc::v{fixtures['keyVersion']}::"

    def decrypt(name: str, value: str) -> bytes | None:
        result = subprocess.run([cli, "decrypt", "-kf", str(directory / "dek.wrapped"), "-sn", service, "--algorithm", algorithm,
                                 "--secret-name", name, "--value-stdin", "--raw"], input=value.removeprefix(prefix).encode(), capture_output=True)
        return result.stdout if result.returncode == 0 else None

    checks: list[tuple[bool, str]] = []
    for s in fixtures["secrets"]:
        value = values.get(s["identifier"], "")
        checks.append((value.startswith(prefix), f"{s['identifier']} has the key version's prefix"))
        for name in [s["identifier"], *s.get("alsoReadAs", [])]:
            checks.append((decrypt(name, value) == s["plaintext"].encode(), f"{s['identifier']} reads as {name}"))
        for name in s.get("mustNotReadAs", []):
            checks.append((decrypt(name, value) is None, f"{s['identifier']} must not read as {name}"))
    first, second = (s["identifier"] for s in fixtures["secrets"][:2])
    checks.append((decrypt(second, values[first]) is None, f"{first} moved under {second} fails authentication"))
    body = bytearray(base64.b64decode(values[first].removeprefix(prefix)))
    body[-1] ^= 1
    checks.append((decrypt(first, base64.b64encode(body).decode()) is None, f"{first} with a flipped tag bit fails authentication"))

    failed = [f"FAIL {what}" for ok, what in checks if not ok]
    summary = f"FAIL {len(failed)} of {len(checks)} checks failed" if failed else f"OK {len(checks)} checks passed"
    return Cell(not failed, f"{summary} decrypting with the native tool", "\n".join(failed))


def last_line(result: subprocess.CompletedProcess[str]) -> str:
    lines = [line for line in (result.stdout + result.stderr).splitlines() if line.startswith(("OK", "FAIL"))]
    return lines[-1] if lines else f"exit {result.returncode}"


def fenced(text: str) -> str:
    """`text` as a Markdown code block whose fence is longer than any backtick run inside it, so
    driver output can't close the block early and have the rest rendered as Markdown."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}\n{text}\n{fence}"


def grid(corner: str, rows: list[str], consumers: list[str], cells: dict[tuple[str, str], Cell]) -> str:
    header = f"| {corner} | " + " | ".join(consumers) + " |"
    rule = "| --- |" + " :---: |" * len(consumers)
    lines = ["| " + r + " | " + " | ".join(("pass" if cells[r, c].ok else "**FAIL**") if (r, c) in cells else "-" for c in consumers) + " |"
             for r in rows]
    return "\n".join([header, rule, *lines])


def expected_pipeline_json(fixtures: dict) -> dict[str, str]:
    """Each pipeline JSON file as every producer must write it, its values masked: laid out as .NET's
    Utf8JsonWriter writes it indented with relaxed escaping. That is one member per line, in ordinal
    file-name order, indented two spaces, a space after each colon, lines ended as the platform ends
    them (CRLF on Windows), no line ending after the closing brace, no byte order mark, and {} for no
    secrets."""
    version = f"enc::v{fixtures['keyVersion']}::"
    names = sorted(s["fileName"] for s in fixtures["pipeline"]["secrets"])  # ASCII names: code point order is ordinal
    members = [f'  "{name}": "{version}<base64>"' for name in names]
    full = "{" + os.linesep + ("," + os.linesep).join(members) + os.linesep + "}"
    return {"secrets.json": full, "secrets.stream.json": full, "secrets.empty.json": "{}"}


def check_pipeline_json(directory: Path, expected: dict[str, str]) -> Cell:
    """Whether a producer's pipeline JSON files are laid out byte for byte as expected. Only masked
    text is ever reported: the values are ciphertext, but none of it is needed to say what differs."""
    problems = []
    for name, want in expected.items():
        try:
            got = ENCRYPTED_VALUE.sub(r'"\1<base64>"', (directory / "pipeline" / name).read_bytes().decode("utf-8"))
        except (OSError, UnicodeDecodeError) as e:
            problems.append(f"{name}: {type(e).__name__}: {e}")
            continue
        if got != want:
            # Split on LF only, so a CR where there should be none, or none where there should be one,
            # shows in the line reported.
            wanted, lines = want.split("\n"), got.split("\n")
            line = next((i for i, (a, b) in enumerate(zip(wanted, lines)) if a != b), min(len(wanted), len(lines)))
            problems.append(f"{name} differs at line {line + 1}: expected {wanted[line] if line < len(wanted) else '<end>'!r}, "
                            f"got {lines[line] if line < len(lines) else '<end>'!r}")
    return Cell(not problems, "OK" if not problems else f"FAIL {problems[0]}", "\n".join(problems))


def system_tar_present() -> bool:
    """Whether the tar every driver unpacks the pipeline's archive with is here: Windows' own bsdtar,
    else the tar on PATH."""
    if WINDOWS:
        return Path(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "tar.exe").is_file()
    return shutil.which("tar") is not None


def selected(requested: str | None, known: dict[str, list[str]], env: dict[str, str],
             parser: argparse.ArgumentParser) -> tuple[list[str], list[str]]:
    """The caches to run, and a note for each configured-out one. Named explicitly, a missing setting
    is an error; by default, an unconfigured one is skipped and said so, never reported as passed."""
    if requested is not None:
        names = [n for n in requested.split(",") if n]
        unknown = set(names) - set(known)
        if unknown:
            parser.error(f"unknown cache(s): {', '.join(sorted(unknown))}")
        for name in names:
            if missing := [v for v in known[name] if not env.get(v)]:
                parser.error(f"cache {name} needs {', '.join(missing)}: set them, or pass --settings")
        return names, []
    names, skipped = [], []
    for name, variables in known.items():
        if missing := [v for v in variables if not env.get(v)]:
            skipped.append(f"skip cache {name}: {', '.join(missing)} not set")
        else:
            names.append(name)
    return names, skipped


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--service", default=os.environ.get("HKDFGUARD_TEST_SERVICE") or DEFAULT_SERVICE)
    parser.add_argument("--cli", default=os.environ.get("HKDFGUARD_CLI") or default_cli(), help="the native hkdfguard tool")
    parser.add_argument("--repos", type=Path, default=ROOT.parent, help="the folder holding the sibling hkdfguard-* checkouts")
    parser.add_argument("--producers", help=f"producers to run (default: {', '.join(PRODUCERS)}, and {' and '.join(PIPELINES)} where they can)")
    parser.add_argument("--consumers", default=",".join([*CONSUMERS, NATIVE]), help="consumers to run (default: %(default)s)")
    parser.add_argument("--sealed", type=Path, help="a folder of releases sealed for this host by linux_pipeline.py seal, for pipeline-sealed to "
                        "import rather than sealing here")
    parser.add_argument("--algorithms", default=",".join(ALGORITHMS), help="AEAD algorithms to run (default: %(default)s)")
    parser.add_argument("--caches", help=f"remote caches to run (default: every configured one of {', '.join(CACHES)}); '' for none")
    parser.add_argument("--settings", type=Path, action="append", default=[],
                        help="a .runsettings or .test.properties file of HKDFGUARD_TEST_* settings; repeatable. The environment wins")
    parser.add_argument("--work", type=Path, help="an existing folder, beneath a key file root and writable by this account only, to make "
                        "the releases in (default: the one the ports' integration tests use)")
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--keep", action="store_true", help="keep the releases folder for inspection")
    args = parser.parse_args()

    producers = [p for p in args.producers.split(",") if p] if args.producers is not None else [*PRODUCERS, *PIPELINES]
    consumers = [c for c in args.consumers.split(",") if c]
    unknown = (set(producers) - {*PRODUCERS, *PIPELINES}) | (set(consumers) - {*CONSUMERS, NATIVE})
    if unknown:
        parser.error(f"unknown producer(s) or consumer(s): {', '.join(sorted(unknown))}")

    algorithms = [a for a in args.algorithms.split(",") if a]
    if not algorithms or set(algorithms) - set(ALGORITHMS):
        parser.error(f"--algorithms takes one or more of {', '.join(ALGORITHMS)}")

    # Settings go to the drivers' environment only; their values are never printed.
    env = dict(os.environ)
    for path in args.settings:
        for name, value in read_settings(path).items():
            env.setdefault(name, value)
    caches, skipped = selected(args.caches, CACHES, env, parser)
    if not Path(args.cli).is_file():
        parser.error(f"the native hkdfguard tool is not at {args.cli}; pass --cli or set HKDFGUARD_CLI")
    sealed: dict | Path | None = args.sealed.resolve() if args.sealed else None
    for p in [p for p in producers if p in PIPELINES]:
        if p == "pipeline-sealed" and sealed:
            continue
        reason = linux_pipeline.unavailable()
        if not reason and p == "pipeline-sealed":
            settings = linux_pipeline.seal_settings(args.cli, args.service)
            sealed, reason = (None, settings) if isinstance(settings, str) else (settings, None)
        if reason:
            if args.producers is not None:
                parser.error(f"{p}: {reason}")
            producers.remove(p)
            skipped.append(f"skip producer {p}: {reason}")
    base = args.work.resolve() if args.work else key_file_folder()
    if not base.is_dir():
        parser.error(f"{base} is missing: run a port's test key provisioning script as an administrator to make it, "
                     "or pass --work with a folder beneath a key file root")
    if not system_tar_present():
        parser.error("the system tar is missing: every driver unpacks the secrets pipeline's archive with it")
    expected_json = expected_pipeline_json(json.loads(FIXTURES.read_text(encoding="utf-8")))
    for note in skipped:
        print(note, flush=True)

    if not args.skip_build:
        build(args.repos.resolve(), (set(producers) | set(consumers)) & set(PRODUCERS))
        if "pipeline-plain" in producers or ("pipeline-sealed" in producers and not args.sealed):
            print("build pipeline: hkdfguard-pipeline (from hkdfguard-native-linux)", flush=True)
            linux_pipeline.build(args.repos.resolve())

    work = work_directory(base)
    print(f"service {args.service}, releases in {work}", flush=True)
    cells: dict[str, dict[tuple[str, str], Cell]] = {a: {} for a in algorithms}
    layout_cells: dict[tuple[str, str], Cell] = {}  # (algorithm, producer): its pipeline JSON's layout
    cache_cells: dict[tuple[str, str], Cell] = {}
    failures: list[str] = []
    readable: dict[str, Path] = {}  # per consumer, a release it read, to build its cache's key ring over
    started = time.monotonic()
    try:
        for a in algorithms:
            for p in producers:
                directory = release_directory(work, a, p)
                if p in PIPELINES:
                    made = import_release(p, directory, a, args.service, args.cli, sealed)
                else:
                    made = invoke(p, ["produce", "--algorithm", a, "--service", args.service, "--fixtures", str(FIXTURES),
                                      "--dir", str(directory), "--cli", args.cli], env)
                print(f"produce {a} {p}: {made.summary}", flush=True)
                if not made.ok:
                    failures.append(f"### produce {a} {p}\n{made.output}")
                    continue
                if p in PRODUCERS:  # the Linux pipeline's is written by this script's own module, not by a port
                    layout = layout_cells[a, p] = check_pipeline_json(directory, expected_json)
                    print(f"  pipeline JSON {a} {p}: {layout.summary}", flush=True)
                    if not layout.ok:
                        failures.append(f"### pipeline JSON written by {p} for {a}\n{layout.output}")
                for c in consumers:
                    if c == NATIVE:
                        cell = decrypt_natively(directory, a, args.service, args.cli)
                    else:
                        cell = invoke(c, ["consume", "--algorithm", a, "--service", args.service,
                                          "--fixtures", str(FIXTURES), "--dir", str(directory)], env)
                    cells[a][p, c] = cell
                    print(f"  {c} <- {a} {p}: {cell.summary}", flush=True)
                    if cell.ok:
                        readable.setdefault(c, directory)
                    else:
                        failures.append(f"### {c} reading the {a} {p} release\n{cell.output}")

        for s in caches:
            for c in [c for c in consumers if c != NATIVE]:
                if c not in readable:
                    failures.append(f"### {c} reading {s}\nno release {c} could read to build a key ring over")
                    continue
                directory = readable[c]
                cell = cache_cells[s, c] = invoke(c, ["cache", "--store", s, "--algorithm", directory.parent.name, "--service",
                                                      args.service, "--fixtures", str(FIXTURES), "--dir", str(directory)], env)
                print(f"cache {s} {c}: {cell.summary}", flush=True)
                if not cell.ok:
                    failures.append(f"### {c} reading {s}\n{cell.output}")
    finally:
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)

    tables = [f"#### {a}\n\n" + grid("producer \\ consumer", producers, consumers, cells[a]) for a in algorithms]
    if layout_cells:
        tables.append("#### pipeline JSON layout\n\n" + grid("algorithm \\ producer", algorithms, [p for p in producers if p in PRODUCERS], layout_cells))
    if caches:
        tables.append("#### remote caches\n\n" + grid("store \\ consumer", caches, [c for c in consumers if c != NATIVE], cache_cells))
    report = "\n\n".join(tables)
    count = sum(len(c) for c in cells.values()) + len(layout_cells) + len(cache_cells)
    print(f"\n{report}\n\n{count} cells in {time.monotonic() - started:.0f}s")
    for note in skipped:
        print(note)
    for failure in failures:
        print(f"\n{failure}")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as f:
            f.write(f"## HkdfGuard interop ({sys.platform})\n\n{report}\n\n" + "\n".join(skipped) + "\n\n"
                    + "\n\n".join(fenced(x) for x in failures) + "\n")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
