package io.github.runsecure.hkdfguard.interop;

import io.github.runsecure.hkdfguard.securefile.KeyFileTrust;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.util.ArrayList;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProviderChain;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.auth.credentials.EnvironmentVariableCredentialsProvider;
import software.amazon.awssdk.auth.credentials.ProfileCredentialsProvider;
import software.amazon.awssdk.profiles.ProfileFile;
import software.amazon.awssdk.profiles.ProfileFileLocation;

/** What the driver reads from the HKDFGUARD_TEST_* settings, and the accounts it trusts. */
final class Settings {
    private static final String DEFAULT_VAULT_ADDRESS = "https://127.0.0.1:8200";

    private static KeyFileTrust keyFileTrust;

    private Settings() {}

    /**
     * The AWS SDK's own credential sources, taking a profile's access keys ahead of an aws login
     * session as the Go driver's SDK does: the environment's access keys, then the shared credentials
     * file's profile (AWS_PROFILE, or default), then the rest of the SDK's default chain. The Java
     * SDK's default chain alone merges the config file into that profile and takes a login_session
     * there ahead of the profile's keys, even one whose token has expired, so it would run as another
     * principal than the other drivers, or not at all. hkdfguard-java's own AWS integration tests read
     * the credentials file on its own for the same reason.
     */
    static AwsCredentialsProvider awsCredentials() {
        var providers = new ArrayList<AwsCredentialsProvider>();
        providers.add(EnvironmentVariableCredentialsProvider.create());
        var credentialsFile = ProfileFileLocation.credentialsFileLocation();
        if (credentialsFile.isPresent()) {
            var profile = System.getenv("AWS_PROFILE");
            providers.add(ProfileCredentialsProvider.builder()
                    .profileFile(ProfileFile.builder().content(credentialsFile.get()).type(ProfileFile.Type.CREDENTIALS).build())
                    .profileName(profile == null || profile.isEmpty() ? "default" : profile)
                    .build());
        }
        providers.add(DefaultCredentialsProvider.builder().build());
        return AwsCredentialsProviderChain.builder().credentialsProviders(providers).build();
    }

    /**
     * The address of the Vault server HKDFGUARD_TEST_VAULT_ADDR names, else a local one. VAULT_*
     * variables are ignored: the clients are configured from the HKDFGUARD_TEST_* settings alone.
     */
    static URI vaultAddress() {
        var address = System.getenv("HKDFGUARD_TEST_VAULT_ADDR");
        return URI.create(address != null && !address.isEmpty() ? address : DEFAULT_VAULT_ADDRESS);
    }

    /**
     * An HttpClient for Vault that follows no redirects (one would carry the token wherever it points,
     * and the Vault cache refuses a client that follows them), trusting the CA
     * HKDFGUARD_TEST_VAULT_CACERT names, and only it, when set.
     */
    static HttpClient vaultHttpClient() throws Exception {
        var builder = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER);
        var ca = System.getenv("HKDFGUARD_TEST_VAULT_CACERT");
        if (ca == null || ca.isEmpty()) {
            return builder.build();
        }
        try (var in = Files.newInputStream(Path.of(ca))) {
            var trusted = KeyStore.getInstance(KeyStore.getDefaultType());
            trusted.load(null, null);
            var index = 0;
            for (var certificate : CertificateFactory.getInstance("X.509").generateCertificates(in)) {
                trusted.setCertificateEntry("ca-" + index++, certificate);
            }
            var trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trustManagers.init(trusted);
            var tls = SSLContext.getInstance("TLS");
            tls.init(null, trustManagers.getTrustManagers(), null);
            return builder.sslContext(tls).build();
        }
    }

    /**
     * Trusts this account to have written the secrets files it reads, as well as Administrators (or
     * root): the matrix writes and reads every file as one account. Never trust an application's
     * own account outside a test or developer host.
     */
    static synchronized KeyFileTrust keyFileTrust() throws IOException, InterruptedException {
        if (keyFileTrust == null) {
            keyFileTrust = System.getProperty("os.name").startsWith("Windows")
                    ? KeyFileTrust.ADMINISTRATORS_ONLY.withWindowsPrincipals(currentUserSid())
                    : KeyFileTrust.ADMINISTRATORS_ONLY.withUnixUserIds(currentUserId());
        }
        return keyFileTrust;
    }

    /** This account's SID, as whoami /user reports it. */
    private static String currentUserSid() throws IOException, InterruptedException {
        var whoami = Path.of(System.getenv("SystemRoot"), "System32", "whoami.exe").toString();
        var process = new ProcessBuilder(whoami, "/user", "/fo", "csv", "/nh").redirectErrorStream(true).start();
        var output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        process.waitFor();
        // "DOMAIN\name","S-1-5-21-..."
        var start = output.lastIndexOf(",\"");
        var sid = start >= 0 && output.endsWith("\"") ? output.substring(start + 2, output.length() - 1) : "";
        if (!sid.startsWith("S-1-")) {
            throw new IllegalStateException("whoami reported no SID");
        }
        return sid;
    }

    /** This process's effective user id: the owner of a file it creates. */
    private static long currentUserId() throws IOException {
        var probe = Files.createTempFile("hkdfguard-interop-", ".uid");
        try {
            return ((Number) Files.getAttribute(probe, "unix:uid")).longValue();
        } finally {
            Files.deleteIfExists(probe);
        }
    }

    static String setting(String name) {
        var value = System.getenv(name);
        if (value == null || value.isEmpty()) {
            throw new IllegalStateException(name + " is not set");
        }
        return value;
    }
}
