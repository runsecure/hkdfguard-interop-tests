using System.Runtime.InteropServices;
using System.Security.Principal;
using HkdfGuard.Integration.HashiCorpVault;
using HkdfGuard.SecureFile;

namespace HkdfGuard.Interop;

internal static partial class Driver
{
    // The Vault server HKDFGUARD_TEST_VAULT_ADDR names, else defaultAddress. VAULT_* variables are
    // ignored: Vault clients are configured from the HKDFGUARD_TEST_* settings alone.
    private static Uri VaultAddress(string defaultAddress)
        => new(Environment.GetEnvironmentVariable("HKDFGUARD_TEST_VAULT_ADDR") is { Length: > 0 } address ? address : defaultAddress);

    // Trusts the CA HKDFGUARD_TEST_VAULT_CACERT names, if any; else the operating system's trust store.
    private static VaultTlsOptions? VaultTls()
        => Environment.GetEnvironmentVariable("HKDFGUARD_TEST_VAULT_CACERT") is { Length: > 0 } ca
            ? new VaultTlsOptions { ServerCertificateFile = ca }
            : null;

    // Trusts this account to have written the secrets files it reads, as well as Administrators (or
    // root): the matrix writes and reads every file as one account. Never trust an application's
    // own account outside a test or developer host.
    private static KeyFileTrust KeyFileTrustForThisAccount()
    {
        if (OperatingSystem.IsWindows())
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new KeyFileTrust { WindowsPrincipals = [identity.User!.Value] };
        }
        return new KeyFileTrust { UnixUserIds = [Libc.geteuid()] };
    }

    private static string Setting(string name)
        => Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : throw new InvalidOperationException($"{name} is not set");

    private static class Libc
    {
        [DllImport("libc")]
        public static extern uint geteuid();
    }
}
