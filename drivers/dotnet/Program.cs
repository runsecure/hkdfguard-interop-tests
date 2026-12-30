// The .NET driver for the HkdfGuard interop matrix: it produces a release (pipeline encryption plus a
// key file the native tool wraps, and the secrets pipeline writer's files, JSON and tar archive),
// consumes any driver's release with its own port's key ring and caches, and reads a remote secret
// store through its cache over that release's key ring. It is the reference the other drivers
// are ported from. See the repository README for the contract every driver follows.

using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using HkdfGuard.Abstractions;
using HkdfGuard.Cache;
using HkdfGuard.CryptoProvider.Managed;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.DataEncryptionKey.FormatProvider;
using HkdfGuard.Interop;
using HkdfGuard.Native;
using HkdfGuard.SecureFile;

var command = args.Length > 0 ? args[0] : null;
var algorithm = Option("--algorithm") ?? "aesgcm256";
var store = Option("--store");
var cli = Option("--cli");
if (command is not ("produce" or "consume" or "cache") || !Driver.Algorithms.ContainsKey(algorithm) || Option("--service") is not { } service
    || Option("--fixtures") is not { } fixturesPath || Option("--dir") is not { } dir
    || (command == "produce" && cli is null) || (command == "cache" && store is null))
{
    Console.Error.WriteLine("usage: HkdfGuard.Interop produce [--algorithm A] --service S --fixtures F --dir D --cli PATH");
    Console.Error.WriteLine("       HkdfGuard.Interop consume [--algorithm A] --service S --fixtures F --dir D");
    Console.Error.WriteLine("       HkdfGuard.Interop cache --store C [--algorithm A] --service S --fixtures F --dir D");
    return 2;
}

try
{
    var fixtures = JsonSerializer.Deserialize<Fixtures>(File.ReadAllText(fixturesPath), Driver.Json)!;
    return command switch
    {
        "produce" => await Driver.Produce(algorithm, service, fixtures, dir, cli!),
        "consume" => await Driver.Consume(algorithm, service, fixtures, dir),
        _ => await Driver.ReadStore(store!, algorithm, service, dir),
    } ? 0 : 1;
}
catch (Exception e)
{
    Console.Error.WriteLine($"FAIL {Driver.Describe(e)}");
    return 1;
}

string? Option(string name)
{
    var i = Array.IndexOf(args, name);
    return i > 0 && i + 1 < args.Length ? args[i + 1] : null;
}

namespace HkdfGuard.Interop
{
    internal static partial class Driver
    {
        private const string ReleaseFile = "release.json";
        private const string KeyFile = "dek.wrapped";
        private const string SecretsDir = "secrets";

        // The algorithms a release's DEK may be used with, by the names the native tool gives them.
        public static readonly IReadOnlyDictionary<string, AeadAlgorithm> Algorithms = new Dictionary<string, AeadAlgorithm>
        {
            ["aesgcm256"] = AeadAlgorithm.Aes256Gcm,
            ["chachapoly"] = AeadAlgorithm.ChaCha20Poly1305,
        };

        public static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true };

        // Does what a release pipeline does: encrypts every fixture under a fresh pipeline key, writes
        // the values, and wraps the key into the key file by handing it to the native tool on
        // standard input.
        public static async Task<bool> Produce(string algorithm, string service, Fixtures fixtures, string dir, string cli)
        {
            using var pipeline = new PipelineDataProtector(new DefaultFormatProvider(), fixtures.KeyVersion, Algorithms[algorithm]);
            var values = new Dictionary<string, string>(fixtures.Secrets.Length);
            foreach (var s in fixtures.Secrets)
            {
                values[s.Identifier] = pipeline.Encrypt(s.Plaintext, s.Identifier);
            }

            await CheckWriteDek(pipeline);

            Directory.CreateDirectory(dir);
            await WriteSecretFiles(pipeline, fixtures, Path.Combine(dir, SecretsDir));
            await WritePipeline(pipeline, fixtures.Pipeline, dir);
            await WrapNatively(cli, Path.Combine(dir, KeyFile), service, pipeline);

            var release = new Release("dotnet", algorithm, service, fixtures.KeyVersion, values);
            await File.WriteAllTextAsync(Path.Combine(dir, ReleaseFile), JsonSerializer.Serialize(release, Json));
            Console.WriteLine($"OK produced {values.Count} secrets and {fixtures.Pipeline.Secrets.Length} pipeline secrets in {dir}");
            return true;
        }

        // Writes the pipeline key with WriteDekAsync straight into the standard input of
        // `hkdfguard wrap --dek-stdin`: never an argument or an environment variable, and never a
        // copy here. Closing its input is what tells the tool the key is complete.
        private static async Task WrapNatively(string cli, string path, string service, PipelineDataProtector pipeline)
        {
            var start = new ProcessStartInfo(cli)
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            foreach (var argument in new[] { "wrap", "-kf", path, "-sn", service, "--dek-stdin" })
            {
                start.ArgumentList.Add(argument);
            }
            using var wrap = Process.Start(start) ?? throw new InvalidOperationException($"{cli} didn't start");
            var stdout = wrap.StandardOutput.ReadToEndAsync();
            var stderr = wrap.StandardError.ReadToEndAsync();

            try
            {
                await pipeline.WriteDekAsync(wrap.StandardInput.BaseStream);
            }
            finally
            {
                wrap.StandardInput.Close();
            }
            await wrap.WaitForExitAsync();
            if (wrap.ExitCode != 0)
            {
                throw new InvalidOperationException($"hkdfguard wrap exited {wrap.ExitCode}: {(await stdout + await stderr).Trim()}");
            }
        }

        // Reads a release as an application would: builds a ring over its key file, which the
        // native library opens under the service's KEK, then reveals every value through the configuration purpose of its key, and caches it.
        public static async Task<bool> Consume(string algorithm, string service, Fixtures fixtures, string dir)
        {
            var (release, ring) = await OpenRelease(algorithm, service, dir);
            await using var ownedRing = ring;

            var checks = new Checker();
            foreach (var s in fixtures.Secrets)
            {
                if (!release.Values.TryGetValue(s.Identifier, out var value))
                {
                    checks.Fail($"{s.Identifier}: missing from the release");
                    continue;
                }
                foreach (var name in new[] { s.Identifier }.Concat(s.AlsoReadAs ?? []))
                {
                    var (got, error) = Attempt(() => Reveal(ring, name, value));
                    checks.Check(error is null && got == s.Plaintext, $"{s.Identifier} reads as {name}: got {Bytes(got)} bytes, {error ?? "wrong plaintext"}");
                }
                foreach (var name in s.MustNotReadAs ?? [])
                {
                    checks.Check(Attempt(() => Reveal(ring, name, value)).Error is not null, $"{s.Identifier} must not read as {name}");
                }
            }

            var (first, second) = (fixtures.Secrets[0], fixtures.Secrets[1]);
            var moved = release.Values[first.Identifier];
            checks.Check(Attempt(() => Reveal(ring, second.Identifier, moved)).Error is not null,
                $"{first.Identifier} moved under {second.Identifier} fails authentication");

            var (tampered, tamperError) = Attempt(() => Tamper(moved));
            if (tamperError is null)
            {
                checks.Check(Attempt(() => Reveal(ring, first.Identifier, tampered!)).Error is not null,
                    $"{first.Identifier} with a flipped tag bit fails authentication");
            }
            else
            {
                checks.Fail($"tampering {first.Identifier}: {tamperError}");
            }

            await CheckCache(checks, new ProtectedCache(ring), fixtures);
            await CheckSecretFiles(checks, ring, fixtures, Path.Combine(dir, SecretsDir));
            await CheckPipeline(checks, ring, fixtures.Pipeline, dir);
            return checks.Finish($"the {release.Producer} {release.Algorithm} release");
        }

        // Writes the release's secrets folder as a pipeline would for FilePerSecretCache: one file per
        // secret, holding its value encrypted under the pipeline key for the file's own name. The
        // folder gets no owner-only ACL on Windows; its parent's inherited one applies.
        private static async Task WriteSecretFiles(PipelineDataProtector pipeline, Fixtures fixtures, string folder)
        {
            Directory.CreateDirectory(folder);
            var written = new Dictionary<string, byte[]>(fixtures.Files.Length);
            foreach (var file in fixtures.Files)
            {
                byte[] contents;
                if (file.Empty)
                {
                    contents = [];
                }
                else if (file.CopyOf is { Length: > 0 } original)
                {
                    contents = written[original];
                }
                else
                {
                    var value = pipeline.Encrypt(fixtures.PlaintextOf(file), file.Name);
                    contents = Encoding.UTF8.GetBytes(file.TrailingNewline ? value + "\n" : value);
                }
                written[file.Name] = contents;
                await File.WriteAllBytesAsync(Path.Combine(folder, file.Name), contents);
            }
        }

        // Reads the release's secrets folder through a FilePerSecretCache over the release's ring: each
        // file reads as its value, is missing, or is refused as its fixture expects, and a name no file
        // can answer - one that isn't a file name in the folder - is missing.
        private static async Task CheckSecretFiles(Checker checks, KeyRing ring, Fixtures fixtures, string folder)
        {
            FilePerSecretCache files;
            try
            {
                files = new FilePerSecretCache(folder, KeyFileTrustForThisAccount(), ring, new DefaultFormatProvider());
            }
            catch (Exception e)
            {
                checks.Fail($"files: opening the secrets folder: {Describe(e)}");
                return;
            }
            foreach (var file in fixtures.Files)
            {
                var (got, error) = await ReadCaught(files, file.Name);
                switch (file.Expect)
                {
                    case "value":
                        checks.Check(error is null && got == fixtures.PlaintextOf(file), $"files: {file.Name} reads as its value: got {Bytes(got)} bytes, {(error is null ? "wrong plaintext" : Describe(error))}");
                        break;
                    case "missing":
                        checks.Check(error is null && got == "", $"files: {file.Name} is missing: got {Bytes(got)} bytes, {Describe(error)}");
                        break;
                    case "refused":
                        // The specific authentication failure: a tag mismatch, not just any error.
                        checks.Check(error is AuthenticationTagMismatchException, $"files: {file.Name} fails authentication: {Describe(error)}");
                        break;
                    default:
                        checks.Fail($"files: {file.Name} expects \"{file.Expect}\", which isn't value, missing or refused");
                        break;
                }
            }
            foreach (var name in fixtures.MissingFiles)
            {
                var (got, error) = await ReadCaught(files, name);
                checks.Check(error is null && got == "", $"files: {name} is missing: got {Bytes(got)} bytes, {Describe(error)}");
            }
        }

        private static async Task<(string? Got, Exception? Error)> ReadCaught(IProtectedReadOnlyCache cache, string name)
        {
            try
            {
                return (await ReadCache(cache, name), null);
            }
            catch (Exception e)
            {
                return (null, e);
            }
        }

        // Reads dir's release and builds a ring over its key file, which only the native library reads.
        private static async Task<(Release Release, KeyRing Ring)> OpenRelease(string algorithm, string service, string dir)
        {
            var release = JsonSerializer.Deserialize<Release>(await File.ReadAllTextAsync(Path.Combine(dir, ReleaseFile)), Json)!;
            if (release.Algorithm != algorithm)
            {
                throw new InvalidOperationException($"the release was encrypted with \"{release.Algorithm}\", not \"{algorithm}\"");
            }
            var ring = await new KeyRingBuilder()
                .WithServiceName(service)
                .WithCryptoProviderFactory(new NativeCryptoProviderFactory())
                .WithKeyFile(release.KeyVersion, Path.Combine(dir, KeyFile), Algorithms[algorithm])
                .BuildAsync();
            return (release, ring);
        }

        // Stores every fixture in a protected cache over the release's ring and reads it back: names
        // that differ in ASCII case share an entry, names that differ in non-ASCII case don't, and an
        // empty value, or a second value under an existing name, is refused.
        private static async Task CheckCache(Checker checks, IProtectedCache cache, Fixtures fixtures)
        {
            foreach (var s in fixtures.Secrets)
            {
                var error = TryAdd(cache, s.Identifier, s.Plaintext);
                if (s.Plaintext.Length == 0)
                {
                    checks.Check(error is ArgumentException, $"cache: an empty {s.Identifier} is refused: {Describe(error)}");
                    continue;
                }
                if (error is not null)
                {
                    checks.Fail($"cache: adding {s.Identifier}: {Describe(error)}");
                    continue;
                }
                foreach (var name in new[] { s.Identifier }.Concat(s.AlsoReadAs ?? []))
                {
                    var (got, readError) = await AttemptAsync(() => ReadCache(cache, name));
                    checks.Check(readError is null && got == s.Plaintext, $"cache: {s.Identifier} reads as {name}: got {Bytes(got)} bytes, {readError ?? "wrong plaintext"}");
                }
                foreach (var name in s.MustNotReadAs ?? [])
                {
                    var (got, readError) = await AttemptAsync(() => ReadCache(cache, name));
                    checks.Check(readError is null && got == "", $"cache: {s.Identifier} is missing as {name}: got {Bytes(got)} bytes, {readError ?? "no error"}");
                }
                if (s.AlsoReadAs is [var again, ..])
                {
                    var addError = TryAdd(cache, again, "again");
                    checks.Check(addError is ArgumentException, $"cache: adding {s.Identifier} again as {again} is refused: {Describe(addError)}");
                }
            }
        }

        // Add zeroes the plaintext it is handed, so it gets a copy.
        private static Exception? TryAdd(IProtectedCache cache, string name, string plaintext)
        {
            var copy = plaintext.ToCharArray();
            try
            {
                cache.Add(name, copy);
                return null;
            }
            catch (Exception e)
            {
                return e;
            }
            finally
            {
                Array.Clear(copy);
            }
        }

        // The value cached under name, or "" if there is none.
        private static async Task<string> ReadCache(IProtectedReadOnlyCache cache, string name)
        {
            var size = await cache.GetMaxDecryptedLengthAsync(name);
            if (size == 0)
            {
                return "";
            }
            var result = GC.AllocateArray<char>(size, pinned: true);
            try
            {
                var written = await cache.DecryptAsync(name, result);
                return new string(result, 0, written);
            }
            finally
            {
                Array.Clear(result);
            }
        }

        private static string Reveal(KeyRing ring, string name, string value)
        {
            var protector = ring.CreateProtector(ProtectedConfigurationPurpose.For(name));
            var result = new char[protector.GetMaxDecryptedLength(value)];
            try
            {
                return new string(result, 0, protector.Decrypt(value, result));
            }
            finally
            {
                Array.Clear(result);
            }
        }

        // Flips one bit in the last byte (the authentication tag) of a formatted value.
        private static string Tamper(string value)
        {
            var match = Regex.Match(value, @"^(enc::v\d+::)(.+)$", RegexOptions.Singleline);
            if (!match.Success)
            {
                throw new FormatException("not an enc::v<version>::<base64> value");
            }
            var body = Convert.FromBase64String(match.Groups[2].Value);
            body[^1] ^= 0x01;
            return match.Groups[1].Value + Convert.ToBase64String(body);
        }

        private static (string? Got, string? Error) Attempt(Func<string> body)
        {
            try
            {
                return (body(), null);
            }
            catch (Exception e)
            {
                return (null, Describe(e));
            }
        }

        private static async Task<(string? Got, string? Error)> AttemptAsync(Func<Task<string>> body)
        {
            try
            {
                return (await body(), null);
            }
            catch (Exception e)
            {
                return (null, Describe(e));
            }
        }

        public static string Describe(Exception? e) => e is null ? "no error" : $"{e.GetType().Name}: {e.Message}";

        // A value's length in UTF-8 bytes: what a failure may say about a value it read, never more.
        private static int Bytes(string? value) => value is null ? 0 : Encoding.UTF8.GetByteCount(value);
    }

    internal sealed record Secret(
        string Identifier,
        string Plaintext,
        string[]? AlsoReadAs,
        string[]? MustNotReadAs);

    // One file a producer writes to the release's secrets folder, and what every consumer's
    // FilePerSecretCache must make of it: "value", "missing" or "refused".
    internal sealed record SecretFile(
        string Name,
        string? Plaintext,
        string? PlaintextOf,
        bool TrailingNewline,
        bool Empty,
        string? CopyOf,
        string Expect);

    internal sealed record Fixtures(int KeyVersion, Secret[] Secrets, SecretFile[] Files, string[] MissingFiles, PipelineFixtures Pipeline)
    {
        // The value file is written with: its own, or the named secret's.
        public string PlaintextOf(SecretFile file)
            => (file.PlaintextOf is { Length: > 0 } of ? Secrets.FirstOrDefault(s => s.Identifier == of)?.Plaintext : null)
                ?? file.Plaintext ?? "";
    }

    internal sealed record Release(
        string Producer,
        string Algorithm,
        string Service,
        int KeyVersion,
        Dictionary<string, string> Values);

    internal sealed class Checker
    {
        private int _passed;
        private int _failed;

        public void Check(bool ok, string message)
        {
            if (ok)
            {
                _passed++;
            }
            else
            {
                Fail(message);
            }
        }

        public void Fail(string message)
        {
            _failed++;
            Console.WriteLine($"FAIL {message}");
        }

        public bool Finish(string what)
        {
            if (_failed > 0)
            {
                Console.Error.WriteLine($"FAIL {_failed} of {_passed + _failed} checks failed reading {what}");
                return false;
            }
            Console.WriteLine($"OK {_passed} checks passed reading {what}");
            return true;
        }
    }
}
