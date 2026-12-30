# hkdfguard-interop-tests

Cross-language tests for HkdfGuard. A release written by one port must be readable by every other
port. A release is a set of pipeline-encrypted secrets, the files and archive the port's secrets
pipeline writer makes of them, and the key file holding their DEK. The native `hkdfguard wrap` tool
writes the key file under the service's KEK in this host's TPM, Secure Enclave or Platform Crypto
Provider. Every release is made once for each AEAD algorithm a DEK can be used with:

| `--algorithm` | Values are encrypted with |
| --- | --- |
| `aesgcm256` | AES-256-GCM |
| `chachapoly` | ChaCha20-Poly1305, under a subkey derived from the DEK |

Each port's own repository already tests its pipeline, its key ring and its caches in that one
language. This repository tests what no single port can: that what any port's pipeline encrypts, with
either algorithm, every other port reads through its native key ring, and that every port's caches
agree on the same names, values and refusals. It also tests that every port's secrets pipeline
writer names, encrypts and lays out its output exactly as the others do, so a deployment can switch
the language its pipeline runs in without changing the application that reads the secrets.

Two more producers are releases of the Linux pipeline tool, `hkdfguard-pipeline` from
hkdfguard-native-linux, whose DEK this host's native library then imports and wraps, whether the host
runs Linux, macOS or Windows (see [The Linux pipeline](#the-linux-pipeline)). One more consumer,
`native`, is the native tool's own `decrypt` command.

hkdfguard-ruby has no driver: it has no pipeline package to produce a release with.

```
producer (dotnet | go | java | node | python)   consumer (dotnet | go | java | node | python)
                                                (native reads release.json's values only)
-------------------------------------------     -------------------------------------------------
pipeline protector generates a 32-byte DEK
encrypts every fixture -> release.json    ───>  builds a KeyRing over dek.wrapped, which only the
                                                  native library opens
encrypts each file fixture for its name         reveals every value under its configuration purpose
  -> secrets/<name>, one file per secret        runs the negative checks
pulls the pipeline fixtures through the         caches every value in a ProtectedCache over the ring
  port's SecretPipelineWriter, over an          reads secrets/ through a FilePerSecretCache over it
  in-memory store, with the same protector      reads pipeline/secrets.json through a
  -> pipeline/secrets.json and its stream         JsonSecretsFileReadOnlyCache over it
     copy, secrets.empty.json, files/,          refuses tampered copies of secrets.json whole
     secrets.tar, unpacked/ (piped to tar)      unpacks secrets.tar with the system tar and reads
wraps the DEK -> dek.wrapped: WriteDek into       it through a FilePerSecretCache
  the stdin of hkdfguard wrap --dek-stdin
                                         ───>  cache: reads each remote secret store through its
                                                own port of that store's cache, over the same ring
```

## Running it

Check out the ports as siblings of this repository. The drivers build against those checkouts:

```
HkdfGuard/
  hkdfguard-dotnet/  hkdfguard-go/  hkdfguard-java/  hkdfguard-node/  hkdfguard-python/
  hkdfguard-native-linux/        (for the Linux pipeline's releases)
  hkdfguard-interop-tests/
```

Toolchains: .NET 10 SDK, Go (the version in `drivers/go/go.mod`), JDK 25 or later, Node 22 or later,
and [uv](https://docs.astral.sh/uv/). The drivers also unpack the pipeline's tar archive with the
system tar: Windows' own `%SystemRoot%\System32\tar.exe`, and GNU tar or bsdtar on `PATH` elsewhere.
Then:

```sh
python scripts/run_matrix.py                 # build every driver, then both algorithms and every configured cache
python scripts/run_matrix.py --skip-build    # reuse the last build
python scripts/run_matrix.py --producers node --consumers java,dotnet
python scripts/run_matrix.py --algorithms chachapoly --caches ''
python scripts/run_matrix.py --producers pipeline-plain,pipeline-sealed   # only the Linux pipeline's releases
python scripts/run_matrix.py --keep          # keep the releases folder to inspect
```

The script prints a producer × consumer grid for each algorithm, an algorithm × producer grid for the
layout of each producer's pipeline JSON (see [The secrets pipeline](#the-secrets-pipeline)), and a
store × consumer grid for the remote caches. It exits 1 if any cell fails, with each failing driver's
output after the grids:

```
#### aesgcm256

| producer \ consumer | dotnet | go | java | node | python | native |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| dotnet | pass | pass | pass | pass | pass | pass |
| go | pass | pass | pass | pass | pass | pass |
| ...

#### pipeline JSON layout

| algorithm \ producer | dotnet | go | java | node | python |
| --- | :---: | :---: | :---: | :---: | :---: |
| aesgcm256 | pass | pass | pass | pass | pass |
| chachapoly | pass | pass | pass | pass | pass |

#### remote caches

| store \ consumer | dotnet | go | java | node | python |
| --- | :---: | :---: | :---: | :---: | :---: |
| awssecretsmanager | pass | pass | pass | pass | pass |
| ...
```

### Which caches run

By default the matrix runs both algorithms and every remote cache whose settings are present, and
prints a `skip …` line, naming the missing settings, for each cache that isn't. A skipped cache is
never reported as passed. Name them with `--caches` to require them: a missing setting is then an
error. `--caches ''` runs none.

The settings are the `HKDFGUARD_TEST_*` variables every port's own integration tests read, so set
up each service as that port's how-to describes (for example `hkdfguard-dotnet/docs/how-to/`), then
either export the variables or pass the files you already have. `--settings` reads a .NET
`.runsettings` file or a `NAME=value` `.test.properties` file, is repeatable, and never overrides
the environment:

```sh
python scripts/run_matrix.py \
  --settings ../hkdfguard-dotnet/aws.runsettings --settings ../hkdfguard-dotnet/azure.runsettings \
  --settings ../hkdfguard-dotnet/google.runsettings --settings ../hkdfguard-dotnet/vault.runsettings
```

| Cache | Needs |
| --- | --- |
| `awssecretsmanager` | `HKDFGUARD_TEST_AWS_SECRET_NAME`, `HKDFGUARD_TEST_AWS_SECRET_JSON`, and AWS credentials and region through the SDKs' default chain |
| `azurekeyvault` | `HKDFGUARD_TEST_AZURE_SECRET_ID`, `HKDFGUARD_TEST_AZURE_SECRET_JSON`, and `az login`; optionally `HKDFGUARD_TEST_AZURE_SEPARATE_SECRETS=true` |
| `googlesecretmanager` | `HKDFGUARD_TEST_GOOGLE_SECRET_NAME`, `HKDFGUARD_TEST_GOOGLE_SECRET_JSON`, and `gcloud auth application-default login` |
| `hashicorpvault` | `HKDFGUARD_TEST_VAULT_SECRET_NAME`, `HKDFGUARD_TEST_VAULT_SECRET_JSON`, `HKDFGUARD_TEST_VAULT_TOKEN`; optionally `HKDFGUARD_TEST_VAULT_ADDR` (default `https://127.0.0.1:8200`), `HKDFGUARD_TEST_VAULT_CACERT` |

The caches are read-only: the matrix never creates, changes or deletes a secret.

> **Security:** the matrix passes settings to the drivers' environment only and never prints them,
> nor any value it reads from a secret store. Keep tokens and access keys out of the settings files
> as each port's how-to says: credentials come from the SDKs' own chains (`aws configure`,
> `az login`, `gcloud auth application-default login`). The one exception is the short-lived Vault
> dev-server token, which those how-tos put in `vault.runsettings`.

### The native package and test service

You need the HkdfGuard native package installed and a provisioned test service. Every port's
provisioning script (`provision-<platform>-test-key`) creates `com.hkdfguard.integration.test.221`,
which is the default. Set `HKDFGUARD_TEST_SERVICE` or pass `--service` to use another.

The native library reads a key file, and the tool writes one, only beneath a key file root, so the
releases go in a fresh folder inside:

| Platform | Folder | Made by |
| --- | --- | --- |
| macOS | `~/.hkdfguard/interop-tests` | The matrix. It is a root only while no policy is installed, unless the policy's `KeyFileRoots` lists `~/.hkdfguard` |
| Linux | `/var/lib/hkdfguard/keys/<user>-tests` | A port's `provision-linux-test-key.sh` |
| Windows | `<first root>\<user>-tests`, the first root being `KeyRootPaths`' or `C:\HkdfGuardKeys` | A port's `provision-windows-test-key.ps1` |

Pass `--work` to use another folder beneath a key file root, writable by this account only. The
folder is removed afterwards unless you pass `--keep`.

The matrix runs every role as one account: it wraps key files and then reads them back. The native
library's default **production** security model on Linux and Windows refuses exactly that, by design:
an application may not read a key file it could have written itself. So run the matrix on a
development or CI host in the **developer** model:

- **Windows:** `SecurityModel` = `1` under `HKLM\Software\Policies\HkdfGuard`. Each driver process
  then logs event 1005 when it reads a key file, which is expected here.
- **Linux:** `security_model = "developer"` in `/etc/hkdfguard/policy.toml`.

Never switch a production host to the developer model to make these tests pass. Under the
production model the matrix can only run as a deployer, which is a different test.

On macOS, run it from a logged-in session and keep the screen unlocked, since the Secure Enclave and
the login keychain refuse a locked one. macOS asks once whether each new program may use the test
KEK: choose **Always Allow**. The Go driver is a new program after every change to its code.

The file caches apply a like rule in each port's own code: by default they read a secrets file only
if Administrators (or root) alone could have written it. Each driver passes a `KeyFileTrust` naming
its own account (its SID on Windows, its uid elsewhere), which is acceptable only on a test or
developer host. **Never trust an application's own account in production.**

The native tool defaults to `C:\Program Files\HkdfGuard\v1\hkdfguard.exe` on Windows and `hkdfguard`
on `PATH` elsewhere; set `HKDFGUARD_CLI` or pass `--cli` to change it.

### The Linux pipeline

A release pipeline runs on Linux, whatever its hosts run. `hkdfguard-pipeline` generates a DEK in an
agent's protected memory, encrypts values under it, and exports it once. The matrix has it encrypt the
fixtures, imports the DEK with this host's native tool, and has every consumer read the release:

| Producer | The DEK reaches this host | Imported with |
| --- | --- | --- |
| `pipeline-plain` | In plaintext, through a pipe (`export --plain-dek-stdout`) | `hkdfguard wrap --dek-stdin` |
| `pipeline-sealed` | In an envelope sealed to this host's ML-KEM-1024 delivery key and signed with ML-DSA-87 | `hkdfguard wrap --dek-envelope-file` |

For `pipeline-sealed`, an altered copy of the envelope must be refused before it is imported, and the
envelope itself must be refused as a replay afterwards.

On Linux with `hkdfguard-pipeline` on `PATH` (or `HKDFGUARD_PIPELINE` set), the tool runs on the host.
Anywhere else it runs in a container, so you need Docker (Linux containers), and the matrix builds its
image from the hkdfguard-native-linux checkout. The container gets no network and no mounts: the request
and the release go through its standard streams. A producer that can't run is skipped with a `skip …`
line, unless you name it in `--producers`.

`pipeline-sealed` needs preparing once per host, since a host accepts only signers its policy pins:

```sh
python scripts/linux_pipeline.py setup
```

This makes a test signer in a private folder of your account (`~/.config/hkdfguard-interop`, or
`%LOCALAPPDATA%\hkdfguard-interop`), makes the test service's delivery key, and prints the policy entry
an administrator must add. It never changes the policy itself. On Linux and Windows only an
administrator can make the delivery key. On macOS it needs macOS 26 or later, and a policy puts the Mac
in production mode, so list `~/.hkdfguard` in its `KeyFileRoots` as the printed policy does. On Windows
it needs Windows 11 24H2 or Windows Server 2025.

**The test signer can deliver a DEK to the test service on every host that pins it.** Pin it only for the
test service, and never on a production host.

To seal on another machine, as CI does, give it the host's delivery key and import what it makes within
the envelopes' lifetime (at most an hour, by the default policy):

```sh
# On the host: writes the public key, and prints its fingerprint
hkdfguard delivery-key show -sn com.hkdfguard.integration.test.221 --public-key-out host.ek
# On Linux
python scripts/linux_pipeline.py seal --host-key host.ek --host-fingerprint <fingerprint> \
  --signer-key signer.key --out sealed
# On the host
python scripts/run_matrix.py --producers pipeline-sealed --sealed sealed
```

An envelope older than the newest one a host has accepted is refused, so import releases in the order
they were sealed.

## What each consumer checks

Every secret in [fixtures/secrets.json](fixtures/secrets.json) is checked, 71 checks per release: 32
over the release's values, caches and `secrets/` folder, as below, then 39 over its secrets pipeline,
as the next section describes. The `native` consumer makes 19 checks, all on the release's values: that
each decrypts with `hkdfguard decrypt` under the names it should and no other, and that a moved or
altered value fails.

- Each value decrypts to its fixture's plaintext under its key's configuration purpose. That
  includes an empty value, non-ASCII text and emoji, and a 3,000-byte value close to the
  4,096-character format limit.
- `alsoReadAs`: keys that differ only in ASCII case read the same value.
- `mustNotReadAs`: keys that differ in non-ASCII case (`Café` vs `CAFÉ`) fail authentication.
- A value moved under another key fails authentication.
- A value with one bit of its authentication tag flipped fails authentication.
- Then every value is added to a `ProtectedCache` over the release's key ring and read back. Each
  reads under its identifier and its `alsoReadAs` names (the cache ignores ASCII case), and is
  missing under its `mustNotReadAs` names. The empty value is refused, since a cache reports a
  missing name as 0 bytes, and adding a value again under another ASCII case is refused.
- Then the release's `secrets/` folder is read through a `FilePerSecretCache` over the same ring,
  trusting the consumer's own account. Each file in the fixtures' `files`
  must be what its `expect` says. `value`: a file encrypted for its own name reads as its plaintext,
  including one with a trailing newline, non-ASCII text, and the 3,000-byte value. `missing`: an
  empty file, and a file whose name starts with `.`, which is no secret's name. `refused`: a copy of
  another secret's file fails authentication, since every value is bound to its file name. Each of
  `missingFiles`, names no file can answer such as `ConnectionStrings:Admin` and `../release.json`,
  is missing without anything outside the folder being read.

### The secrets pipeline

The fixtures' `pipeline` section is a secret store's contents and the names a pipeline pulls from
it. Each producer runs them through its port's real `SecretPipelineWriter` base, subclassed over an
in-memory store, and with the same pipeline protector as the release. So the release's key ring
reads every value it writes. The store holds whole-value secrets and a JSON object read by
`name#key`: one key a string with JSON escapes, one with non-ASCII text, and an integer, a decimal
and `true`, which are read as their JSON text. A nested object holds keys of the same names, which
must never be read. Store names and keys come in pairs that differ only in ASCII case (`Prod/Db` and
`prod/db`, `#Password` and `#password`). Each value is bound to its file name, its name with every `/`
and `#` made `__`.

Each consumer then reads the producer's `pipeline` folder (39 checks):

- `secrets.json`, read through a `JsonSecretsFileReadOnlyCache` over the release's key ring: every
  value reads under its file name and, since the cache ignores ASCII case, under each `alsoReadAs`
  name. `prod__db` reads `Prod/Db`'s value: only one of the pair was pulled.
- Names the file doesn't hold are missing (`missingLookups`). So is each name that can't be a
  secret's (`invalidLookups`): a store name with `/` and `#`, `../secrets.json`, `.hidden`, a
  trailing space, and `prod__apı-key`, whose dotless `ı` folds onto `I` when case is ignored and must
  never match `prod__api-key`.
- `secrets.stream.json`, written to a stream, is `secrets.json` byte for byte.
- `secrets.empty.json`, from a pull that found none of the secrets it named, is exactly `{}`, and
  reads as holding nothing.
- Two copies of `secrets.json`, one with two values swapped and one with a flipped authentication tag bit, are
  each refused whole. A lookup of a member neither change touched fails authentication too: the file
  is delivered as one, so it is loaded as one.
- The consumer unpacks `secrets.tar` with the system tar, from its standard input and with
  `--no-same-owner`, into a fresh folder. That folder must hold exactly the secrets' files, each the
  file `WriteProtectedSecretFiles` wrote byte for byte, and each reads as its value through a
  `FilePerSecretCache`.

The Linux pipeline's releases have the same folder, laid out by `scripts/linux_pipeline.py` as a pipeline
using the tool would. Their layout isn't compared with .NET's.

The producer checks the writer itself before writing anything. Each file name is the one the
fixtures give. The constructor refuses each `refused` list: no names; two names whose file names
differ only in ASCII case, which a case-insensitive file system would write as one file; a store
name the store can't hold; an empty key; and a file name that `FilePerSecretCache` couldn't read.
The pull keeps exactly the secrets named, and the pull of the `missing` names fails as missing and
keeps nothing. Those names include values the writer must leave out: an empty string, `null`, an
object, an array, a key of a value that isn't JSON, and an empty secret. The archive, piped into a
`tar -x` process the producer runs, unpacks to exactly the files `WriteProtectedSecretFiles` wrote.

The matrix compares every producer's pipeline JSON with the layout .NET's `Utf8JsonWriter` gives it,
indented with relaxed escaping, with each `enc::v3::` value's base64 masked. A one-producer run is
checked too. The layout has one member per line in ordinal file-name order (`Prod__Db` before
`brace`). Each line is indented two spaces, with a space after each colon. Lines end as the platform
ends them, CRLF on Windows and LF elsewhere. There is no byte order mark, no line ending after the
closing brace, and `{}` when there are no secrets. A mismatch fails the run, and the report shows the
first differing line, masked.

### Remote caches

Each consumer then reads each configured secret store through its own port of that store's cache,
over the key ring of a release it read, and compares what it reads with the store's
`HKDFGUARD_TEST_*_SECRET_JSON`, the JSON object the secret is expected to hold:

- AWS Secrets Manager, Azure Key Vault and Google Secret Manager: the secret, read whole, is a JSON
  object with exactly the expected members. Each member reads as `name#key`.
- HashiCorp Vault: each expected key of the KV secret at `HKDFGUARD_TEST_VAULT_SECRET_NAME`'s path
  reads as `path#key`.
- Every store: a key in another ASCII case, and a key the secret doesn't hold, are missing (keys
  match exactly).
- Azure Key Vault only: the secret's name in upper case reads the same secret (Key Vault ignores
  case in names), and with `HKDFGUARD_TEST_AZURE_SEPARATE_SECRETS=true`, each member also reads as a
  secret of its own, named by its key.

A string member is compared as its text, and `true`, `false` or an integer as its JSON text, the
way every port caches them. Other numbers, `null`, objects and arrays aren't compared member by
member, since not every port's JSON reader keeps a number's exact text.

## The driver contract

Each driver lives in `drivers/<language>` and takes the same arguments. `--algorithm` is `aesgcm256`
(the default) or `chachapoly`; `--store` is one of `awssecretsmanager`, `azurekeyvault`,
`googlesecretmanager` or `hashicorpvault`:

```
produce [--algorithm A] --service S --fixtures F --dir D --cli PATH
consume [--algorithm A] --service S --fixtures F --dir D
cache --store C [--algorithm A] --service S --fixtures F --dir D
```

`produce` writes these to `D`, which the matrix creates first:
- `release.json`, holding `producer`, `algorithm`, `service`, `keyVersion` and `values`
  (identifier to `enc::v<version>::<base64>`)
- `dek.wrapped`, the key file
- `secrets/`, one file per entry of the fixtures' `files`, named by its `name`. It holds, encrypted
  by the same pipeline protector for that name, its `plaintext` or the `plaintext` of the secret
  `plaintextOf` names, followed by a newline when `trailingNewline` is set. If `empty` is set the file
  is empty, and if `copyOf` is set it is a byte-for-byte copy of that earlier file. On Windows,
  create the folder without an owner-only ACL, as the matrix does for `D`.
- `pipeline/`, the secrets pipeline writer's output, as [The pipeline folder](#the-pipeline-folder)
  below describes.

The producer gets the DEK only through its protector's write-DEK method (the table below), never by
formatting the key itself. First it writes the DEK into a buffer in memory, preferably pinned, and
checks the buffer holds exactly 44 base64 characters, with no line ending. Where the protector has a
key-as-base64 accessor (.NET `GetKeyAsBase64`, Go `KeyBase64`), they must be the same characters as
its. Then it zeroes the buffer. Next it starts `hkdfguard wrap -kf D/dek.wrapped -sn S --dek-stdin`
and has write-DEK write straight into that process's standard input, which it then closes. The DEK is
never an argument or an environment variable, and nothing derived from it is written anywhere but the
key file.

#### The pipeline folder

The producer subclasses its port's `SecretPipelineWriter` base over an in-memory store (Go: gives
`pipeline.New` a `SecretStore`). The store holds the fixtures' `pipeline.store`. A store name is valid
if it matches `^[A-Za-z0-9/_.-]+$`, and there is no default key. To read a secret, the store looks
up its name exactly, matching case. If the name is there, the store hands the UTF-8 bytes of its text
to the base's protect-secret helper, which protects the whole value and, for a JSON object, each key
requested. It zeroes those bytes afterwards. If the name isn't there, it returns without a value.
Every writer uses the release's pipeline protector and never disposes it. In order:

1. For each `pipeline.secrets` entry, the base's file-name function of `name` is `fileName`.
2. The writer constructor refuses each list in `pipeline.refused` with the port's invalid-argument
   error.
3. A writer over the `name`s of `pipeline.secrets`, in fixture order, pulls without error. Its
   protected secrets are exactly the `fileName`s. It then writes, creating `D/pipeline` first:
   - `secrets.json`: write-JSON-secrets to that path.
   - `secrets.stream.json`: write-JSON-secrets-to-a-stream into a file the producer opens, then
     closes.
   - `files/`: write-protected-secret-files to that folder.
   - `secrets.tar`: write-protected-secret-files-to-a-stream into a file the producer opens, then
     closes.
   - `unpacked/`: the producer creates the folder and starts the system tar (below) with
     `-x --no-same-owner -f - -C D/pipeline/unpacked`. It has write-protected-secret-files-to-a-stream
     write into tar's standard input, closes that input, and requires exit code 0. Each file in
     `files/` must then be in `unpacked/`, byte for byte.
4. A writer over `pipeline.missing` fails its pull with the port's missing-secret error. Its protected
   secrets are then empty. It writes `secrets.empty.json` with write-JSON-secrets to that path.

The system tar is `%SystemRoot%\System32\tar.exe` on Windows and `tar` on `PATH` elsewhere. It
always runs as a child process with its arguments in a list, never through a shell. If any step
fails, `produce` prints `FAIL …` and exits 1. It never prints a value or a protected secret.

`consume`, after the `secrets/` checks, reads `D/pipeline` and makes these 39 checks, in this order,
whatever happened to the ones before. Each cache is built with `KeyFileTrust` naming the driver's
own account, the release's key ring and the default format provider. "Missing" means 0 bytes and no
error. "Fails authentication" means the same error the `refused` file check expects (.NET:
`AuthenticationTagMismatchException`).

1. A `JsonSecretsFileReadOnlyCache` over `secrets.json` reads, for each `pipeline.secrets` entry,
   its `fileName` and then each `alsoReadAs` name as its `plaintext`. That makes 14 checks.
2. The same cache has each name in `missingLookups`, then each in `invalidLookups`, as missing.
   That makes 8 checks.
3. `secrets.stream.json` is `secrets.json`, byte for byte.
4. `secrets.empty.json` is exactly the 2 bytes `{}`.
5. A new cache over `secrets.empty.json` has the first `pipeline.secrets` entry's `fileName` as
   missing.
6. The work folder is `D/pipeline/consumed-by-<driver>` (`consumed-by-go`, and so on). The consumer
   deletes it if it is there, then makes it, on Windows without an owner-only ACL. It parses
   `secrets.json`'s members in file order; fewer than 3 fails here. Then come 2 checks, each through
   a new cache over a file the consumer writes in any valid JSON layout. Each must fail
   authentication when it looks up the last member, which neither change touches:
   - `swapped.json`, with the values of the first two members exchanged.
   - `flipped.json`, with the first member's value tampered as the release's tag check does: the low
     bit of the last byte of its decoded base64 body flipped.
7. The consumer makes `unpacked/` in the work folder. It streams `secrets.tar` into the standard input
   of the system tar, run with `-x --no-same-owner -f - -C <work>/unpacked`, closes that input, and
   requires exit code 0. A failure here fails here and skips the rest. Then come 12 checks:
   - the folder's entries are exactly the `fileName`s, compared as ordinal sets (1 check);
   - through a `FilePerSecretCache` over it, each `pipeline.secrets` entry's file is `files/`'s
     byte for byte, and reads under its exact `fileName` as its `plaintext` (11 checks).

A file that is missing makes its checks fail, not the driver crash. Its checks print `FAIL` lines
and leave the others to run.

The ports name these methods differently:

| | .NET | Go | Java | Node | Python |
| --- | --- | --- | --- | --- | --- |
| write-DEK | `WriteDekAsync(stream)` | `WriteDEK(ctx, w)` | `writeDekAsync(out)` | `writeDek(writable)` | `write_dek(stream)` |
| Writer base | `SecretPipelineWriter` | `pipeline.New` + `SecretStore` | `SecretPipelineWriterBase` | `SecretPipelineWriter` | `SecretPipelineWriter` |
| read one secret | `ReadSecretAsync` | `SecretStore.ReadSecret` | `readSecret` | `readSecret` | `_read_secret` |
| protect-secret | `ProtectSecret` | `Secret.ProtectSecret` | `protectSecret` | `protectSecret` | `_protect_secret` |
| file name | `GetFileName` | `pipeline.FileName` | `getFileName` | `getFileName` | `get_file_name` |
| pull | `PullSecretsAsync` | `PullSecrets` | `pullSecretsAsync` | `pullSecrets` | `pull_secrets` |
| write-JSON-secrets | `WriteJsonSecrets(path)` | `WriteJSONSecrets` | `writeJsonSecrets(Path)` | `writeJsonSecrets` | `write_json_secrets` |
| …to a stream | `WriteJsonSecretsAsync` | `WriteJSONSecretsTo` | `writeJsonSecretsAsync` | `writeJsonSecretsTo` | `write_json_secrets_to_stream` |
| write-protected-secret-files | `WriteProtectedSecretFiles` | `WriteProtectedSecretFiles` | `writeProtectedSecretFiles` | `writeProtectedSecretFiles` | `write_protected_secret_files` |
| …to a stream (tar) | `WriteProtectedSecretFilesAsync` | `WriteProtectedSecretFilesTo` | `writeProtectedSecretFilesAsync` | `writeProtectedSecretFilesTo` | `write_protected_secret_files_to_stream` |
| invalid-argument error | `ArgumentException` | `ErrInvalidArgument` | `IllegalArgumentException` | `InvalidArgumentError` | `ValueError` |
| missing-secret error | `KeyNotFoundException` | `ErrSecretNotFound` | `NoSuchElementException` | `SecretsNotFoundError` | `KeyNotFoundError` |
| JSON secrets cache | `JsonSecretsFileReadOnlyCache` | `jsonsecretsfile.New` | `JsonSecretsFileReadOnlyCacheImpl` | `JsonSecretsFileReadOnlyCache` | `JsonSecretsFileReadOnlyCache` |

Python's `_async` variants, `write_dek_async`, `write_json_secrets_async` and
`write_protected_secret_files_async`, may be used in place of the stream methods. Every write-to-a-
stream method flushes its destination and leaves it open, so the driver closes it.

`consume` refuses a release whose `algorithm` isn't its `--algorithm`. It builds its key ring over
`D/dek.wrapped` with its port's native crypto provider and that algorithm; it never unwraps the DEK
itself. `cache` builds its key ring over `D`'s release exactly as `consume` does. Each cache is built
from the settings above, with credentials from the SDK's default chain.

`consume` and `cache` print `FAIL <check>` for each failed check and end with one `OK …` or
`FAIL …` line. Neither prints a value it decrypts or reads.

Exit codes for all three:

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | A check failed |
| 2 | Usage error |

## Develop or published packages

The drivers reference the sibling checkouts: Go `replace` directives, Node `file:` links, uv path
sources, .NET `ProjectReference`s, and the Java `0.9.2` that `mvnw install` puts in the
local repository. To test published packages instead, replace those references with version numbers.
Each driver's manifest says where.

Third-party dependencies are pinned by committed lockfiles: `drivers/go/go.sum`,
`drivers/node/package-lock.json`, `drivers/python/uv.lock` and `drivers/dotnet/packages.lock.json`.
The matrix installs with `npm ci`, `uv sync --locked` and `dotnet restore --locked-mode`, which fail
rather than re-resolve when a lockfile no longer matches its manifest. When a port adds or changes a
dependency, refresh the lockfile on purpose and review the diff: `npm install` in `drivers/node`,
`uv lock --project drivers/python`, `go mod tidy` in `drivers/go`, or
`dotnet restore drivers/dotnet/HkdfGuard.Interop.csproj --force-evaluate`. That last one also
re-evaluates every hkdfguard-dotnet project the driver references, and rewrites their own
`packages.lock.json` files in that checkout, so run `git checkout -- '*packages.lock.json'` in
hkdfguard-dotnet afterwards. The driver's lockfile is the only one to keep.

## CI

[.github/workflows/interop.yml](.github/workflows/interop.yml) checks out every port side by side at
one ref (default `develop`) and runs the matrix. Key files only open on the host that wrapped them,
so the whole matrix runs in one job, on the platform the run's `platform` input names. That job needs a
self-hosted runner on that platform, labelled `hkdfguard-interop`, with the native package installed and
the test service provisioned. The workflow is manual-dispatch only until such runners exist.

Before it, a job on a hosted Linux runner seals the [Linux pipeline's](#the-linux-pipeline) releases to
that runner, so a macOS or Windows runner needs no Docker for them. `pipeline-plain` still does, and is
skipped without it.

The job builds and runs six other repositories' code, at a ref the caller chooses, on a host that
holds a KEK. Set it up so that code is never trusted more than it has to be:

- **Register the runner with `--ephemeral`**, so each job gets a fresh runner and nothing a build
  leaves behind (`~/.m2`, caches, a modified toolchain) reaches the next one. Give the host no other
  job and no other service's KEK: the test KEK is the only one it should ever hold.
- **Create the `hkdfguard-interop` environment** in this repository's settings with a
  required-reviewers rule. The job runs inside it, so every dispatch waits for a reviewer, and the
  secrets below exist only for that job.
- **If the port repositories are private**, add `HKDFGUARD_PORTS_TOKEN` to that environment: a
  fine-grained token with read-only *Contents* on the five port repositories and hkdfguard-native-linux and nothing else. The
  workflow hands it to the checkout steps only and no checkout keeps it in `.git/config`, so the
  ports' build scripts never see it. Public ports need no token.
- **To test sealed delivery**, run `linux_pipeline.py setup` for one runner, pin that one signer on every
  runner, and add to the environment: the secret `HKDFGUARD_TEST_SIGNER_KEY`, the base64 of its
  `signer.key`; and for each platform the variables `HKDFGUARD_DELIVERY_KEY_<PLATFORM>`, the base64 of
  what `hkdfguard delivery-key show --public-key-out` writes there, and
  `HKDFGUARD_DELIVERY_FINGERPRINT_<PLATFORM>`, for `LINUX`, `MACOS` or `WINDOWS`. Without them the
  producer is skipped with a warning. Approve the matrix job within an hour of the seal job, or the
  envelopes expire.
- **Optionally set the `HKDFGUARD_TEST_SERVICE` variable** if the runner's test KEK is not
  `com.hkdfguard.integration.test.221`.
- **To run the remote caches**, set their `HKDFGUARD_TEST_*` settings (see
  [Which caches run](#which-caches-run)) as variables of the
  `hkdfguard-interop` environment. They are secret identifiers, not credentials. Sign the
  runner host in to each cloud through its SDK's own chain, with an identity that holds only the
  test policies from each port's how-to: an instance role or IAM Roles Anywhere for AWS, a managed
  identity for Azure, a service account for Google. Never store a cloud credential in the
  repository or its secrets. The workflow passes no Vault settings: a Vault token is a credential,
  and a dev server's lasts a day.

The `ref` input must be a branch or tag name. The workflow refuses pull-request refs
(`refs/pull/N/head` is where a fork's PR lands in the base repository) and bare commit SHAs (a
fork's PR commits are fetchable by SHA), because either would run a contributor's build scripts on
the KEK host. To test a contributor's change, merge it to a branch first.
