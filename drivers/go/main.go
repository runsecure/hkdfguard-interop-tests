// Command interop is the Go driver for the HkdfGuard interop matrix: it produces a release (pipeline
// encryption plus a key file the native tool wraps, and the secrets pipeline writer's files, JSON and
// tar archive), consumes any driver's release with its own port's key ring and caches, and reads a remote secret store through its cache over that release's key ring. See the repository
// README for the contract every driver follows.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/cache"
	"github.com/runsecure/hkdfguard-go/cache/filepersecret"
	"github.com/runsecure/hkdfguard-go/cryptoprovider/managed"
	"github.com/runsecure/hkdfguard-go/dek"
	"github.com/runsecure/hkdfguard-go/native"
)

const (
	releaseFile  = "release.json"
	keyFile      = "dek.wrapped"
	secretsDir   = "secrets"
	formatPrefix = "enc::v"
)

// algorithms are those a release's DEK may be used with, by the names the native tool gives them.
var algorithms = map[string]hkdfguard.AeadAlgorithm{
	"aesgcm256":  hkdfguard.AES256GCM,
	"chachapoly": hkdfguard.ChaCha20Poly1305,
}

type secret struct {
	Identifier    string   `json:"identifier"`
	Plaintext     string   `json:"plaintext"`
	AlsoReadAs    []string `json:"alsoReadAs,omitempty"`
	MustNotReadAs []string `json:"mustNotReadAs,omitempty"`
}

// secretFile is one file a producer writes to the release's secrets folder, and what every
// consumer's FilePerSecretCache must make of it: "value", "missing" or "refused".
type secretFile struct {
	Name            string `json:"name"`
	Plaintext       string `json:"plaintext,omitempty"`
	PlaintextOf     string `json:"plaintextOf,omitempty"`
	TrailingNewline bool   `json:"trailingNewline,omitempty"`
	Empty           bool   `json:"empty,omitempty"`
	CopyOf          string `json:"copyOf,omitempty"`
	Expect          string `json:"expect"`
}

type fixtures struct {
	KeyVersion   int              `json:"keyVersion"`
	Secrets      []secret         `json:"secrets"`
	Files        []secretFile     `json:"files"`
	MissingFiles []string         `json:"missingFiles"`
	Pipeline     pipelineFixtures `json:"pipeline"`
}

// plaintext is the value the file is written with: its own, or the named secret's.
func (f fixtures) plaintext(file secretFile) string {
	if file.PlaintextOf != "" {
		for _, s := range f.Secrets {
			if s.Identifier == file.PlaintextOf {
				return s.Plaintext
			}
		}
	}
	return file.Plaintext
}

type release struct {
	Producer   string            `json:"producer"`
	Algorithm  string            `json:"algorithm"`
	Service    string            `json:"service"`
	KeyVersion int               `json:"keyVersion"`
	Values     map[string]string `json:"values"`
}

var ctx = context.Background()

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	flags := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	algorithm := flags.String("algorithm", "aesgcm256", "the algorithm the release's DEK is used with: aesgcm256 or chachapoly")
	store := flags.String("store", "", "the remote secret store to read (cache only)")
	service := flags.String("service", "", "the provisioned service name")
	fixturesPath := flags.String("fixtures", "", "the shared fixtures file")
	dir := flags.String("dir", "", "the release directory to write (produce) or read (consume, cache)")
	cli := flags.String("cli", "", "the native hkdfguard tool (produce only)")
	_ = flags.Parse(os.Args[2:])
	if _, known := algorithms[*algorithm]; !known || *service == "" || *fixturesPath == "" || *dir == "" {
		usage()
	}

	f, err := readFixtures(*fixturesPath)
	if err != nil {
		fatal(err)
	}
	switch os.Args[1] {
	case "produce":
		if *cli == "" {
			usage()
		}
		err = produce(*algorithm, *service, f, *dir, *cli)
	case "consume":
		err = consume(*algorithm, *service, f, *dir)
	case "cache":
		if *store == "" {
			usage()
		}
		err = readStore(*store, *algorithm, *service, *dir)
	default:
		usage()
	}
	if err != nil {
		fatal(err)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: interop produce [--algorithm A] --service S --fixtures F --dir D --cli PATH")
	fmt.Fprintln(os.Stderr, "       interop consume [--algorithm A] --service S --fixtures F --dir D")
	fmt.Fprintln(os.Stderr, "       interop cache --store C [--algorithm A] --service S --fixtures F --dir D")
	os.Exit(2)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "FAIL", err)
	os.Exit(1)
}

func readFixtures(path string) (fixtures, error) {
	var f fixtures
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &f)
	}
	return f, err
}

// produce does what a release pipeline does: encrypts every fixture under a fresh pipeline key,
// writes the values and the secrets pipeline writer's output, and wraps the key into the key file by
// writing it into the native tool's standard input.
func produce(algorithm, service string, f fixtures, dir, cli string) error {
	pipeline, err := managed.NewPipelineDataProtector(dek.NewDefaultFormatProvider(), f.KeyVersion, algorithms[algorithm])
	if err != nil {
		return err
	}
	defer pipeline.Close()

	values := make(map[string]string, len(f.Secrets))
	for _, s := range f.Secrets {
		if values[s.Identifier], err = pipeline.Encrypt(ctx, []byte(s.Plaintext), s.Identifier); err != nil {
			return fmt.Errorf("encrypting %s: %w", s.Identifier, err)
		}
	}

	if err := checkWriteDEK(pipeline); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeSecretFiles(pipeline, f, filepath.Join(dir, secretsDir)); err != nil {
		return err
	}
	if err := writePipeline(pipeline, f.Pipeline, dir); err != nil {
		return err
	}
	if err := wrapNatively(cli, filepath.Join(dir, keyFile), service, pipeline); err != nil {
		return err
	}

	data, err := json.MarshalIndent(release{"go", algorithm, service, f.KeyVersion, values}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, releaseFile), data, 0o600); err != nil {
		return err
	}
	fmt.Printf("OK produced %d secrets and %d pipeline secrets in %s\n", len(values), len(f.Pipeline.Secrets), dir)
	return nil
}

// consume reads a release as an application would: builds a ring over its key file,
// which the native library opens under the service's KEK, then reveals every value through the
// configuration purpose of its key, and caches it.
func consume(algorithm, service string, f fixtures, dir string) error {
	r, ring, err := openRelease(algorithm, service, dir)
	if err != nil {
		return err
	}
	defer ring.Close()

	c := &checker{}
	for _, s := range f.Secrets {
		value, ok := r.Values[s.Identifier]
		if !ok {
			c.fail("%s: missing from the release", s.Identifier)
			continue
		}
		for _, name := range append([]string{s.Identifier}, s.AlsoReadAs...) {
			got, err := reveal(ring, name, value)
			c.check(err == nil && got == s.Plaintext, "%s reads as %s: got %d bytes, %v", s.Identifier, name, len(got), err)
		}
		for _, name := range s.MustNotReadAs {
			_, err := reveal(ring, name, value)
			c.check(err != nil, "%s must not read as %s", s.Identifier, name)
		}
	}

	first, second := f.Secrets[0], f.Secrets[1]
	_, err = reveal(ring, second.Identifier, r.Values[first.Identifier])
	c.check(err != nil, "%s moved under %s fails authentication", first.Identifier, second.Identifier)

	tampered, err := tamper(r.Values[first.Identifier])
	if err == nil {
		_, err = reveal(ring, first.Identifier, tampered)
		c.check(err != nil, "%s with a flipped tag bit fails authentication", first.Identifier)
	} else {
		c.fail("tampering %s: %v", first.Identifier, err)
	}

	checkCache(c, cache.New(ring), f)
	checkSecretFiles(c, ring, f, filepath.Join(dir, secretsDir))
	checkPipeline(c, ring, f.Pipeline, dir)
	return c.result(fmt.Sprintf("the %s %s release", r.Producer, r.Algorithm))
}

// writeSecretFiles writes the release's secrets folder as a pipeline would for FilePerSecretCache:
// one file per secret, holding its value encrypted under the pipeline key for the file's own name.
func writeSecretFiles(pipeline *managed.PipelineDataProtector, f fixtures, folder string) error {
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return err
	}
	written := make(map[string][]byte, len(f.Files))
	for _, file := range f.Files {
		var contents []byte
		switch {
		case file.Empty:
		case file.CopyOf != "":
			contents = written[file.CopyOf]
		default:
			value, err := pipeline.Encrypt(ctx, []byte(f.plaintext(file)), file.Name)
			if err != nil {
				return fmt.Errorf("encrypting the file %s: %w", file.Name, err)
			}
			contents = []byte(value)
			if file.TrailingNewline {
				contents = append(contents, '\n')
			}
		}
		written[file.Name] = contents
		if err := os.WriteFile(filepath.Join(folder, file.Name), contents, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// checkSecretFiles reads the release's secrets folder through a FilePerSecretCache over the release's
// ring: each file reads as its value, is missing, or is refused as its fixture expects, and a name no
// file can answer - one that isn't a file name in the folder - is missing.
func checkSecretFiles(c *checker, ring *dek.KeyRing, f fixtures, folder string) {
	trust, err := keyFileTrust()
	if err != nil {
		c.fail("files: trusting this account: %v", err)
		return
	}
	files, err := filepersecret.New(folder, trust, ring, dek.NewDefaultFormatProvider(), filepersecret.Options{})
	if err != nil {
		c.fail("files: opening the secrets folder: %v", err)
		return
	}
	for _, file := range f.Files {
		got, err := readCache(files, file.Name)
		switch file.Expect {
		case "value":
			c.check(err == nil && got == f.plaintext(file), "files: %s reads as its value: got %d bytes, %v", file.Name, len(got), err)
		case "missing":
			c.check(err == nil && got == "", "files: %s is missing: got %d bytes, %v", file.Name, len(got), err)
		case "refused":
			c.check(errors.Is(err, hkdfguard.ErrAuthenticationFailed), "files: %s fails authentication: %v", file.Name, err)
		default:
			c.fail("files: %s expects %q, which isn't value, missing or refused", file.Name, file.Expect)
		}
	}
	for _, name := range f.MissingFiles {
		got, err := readCache(files, name)
		c.check(err == nil && got == "", "files: %s is missing: got %d bytes, %v", name, len(got), err)
	}
}

// openRelease reads dir's release and builds a ring over its key file, which only the native library
// reads.
func openRelease(algorithm, service, dir string) (release, *dek.KeyRing, error) {
	var r release
	data, err := os.ReadFile(filepath.Join(dir, releaseFile))
	if err == nil {
		err = json.Unmarshal(data, &r)
	}
	if err != nil {
		return r, nil, err
	}
	if r.Algorithm != algorithm {
		return r, nil, fmt.Errorf("the release was encrypted with %q, not %q", r.Algorithm, algorithm)
	}
	ring, err := dek.Build(ctx, dek.Config{
		CryptoProviderFactory: native.NewFactory(),
		ServiceName:           service,
		KeyFiles:              []dek.KeyFile{{Version: r.KeyVersion, Path: filepath.Join(dir, keyFile), Algorithm: algorithms[algorithm]}},
	})
	if err != nil {
		return r, nil, fmt.Errorf("building the key ring: %w", err)
	}
	return r, ring, nil
}

// checkCache stores every fixture in a protected cache over the release's ring and reads it back:
// names that differ in ASCII case share an entry, names that differ in non-ASCII case don't, and an
// empty value, or a second value under an existing name, is refused.
func checkCache(c *checker, protected hkdfguard.ProtectedCache, f fixtures) {
	for _, s := range f.Secrets {
		err := protected.Add(ctx, s.Identifier, []byte(s.Plaintext))
		if s.Plaintext == "" {
			c.check(errors.Is(err, cache.ErrEmptyValue), "cache: an empty %s is refused: %v", s.Identifier, err)
			continue
		}
		if err != nil {
			c.fail("cache: adding %s: %v", s.Identifier, err)
			continue
		}
		for _, name := range append([]string{s.Identifier}, s.AlsoReadAs...) {
			got, err := readCache(protected, name)
			c.check(err == nil && got == s.Plaintext, "cache: %s reads as %s: got %d bytes, %v", s.Identifier, name, len(got), err)
		}
		for _, name := range s.MustNotReadAs {
			got, err := readCache(protected, name)
			c.check(err == nil && got == "", "cache: %s is missing as %s: got %d bytes, %v", s.Identifier, name, len(got), err)
		}
		if len(s.AlsoReadAs) > 0 {
			err := protected.Add(ctx, s.AlsoReadAs[0], []byte("again"))
			c.check(errors.Is(err, hkdfguard.ErrAlreadyExists), "cache: adding %s again as %s is refused: %v", s.Identifier, s.AlsoReadAs[0], err)
		}
	}
}

// readCache is the value cached under name, or "" if there is none.
func readCache(protected hkdfguard.ProtectedReadOnlyCache, name string) (string, error) {
	size, ok, err := protected.MaxDecryptedLength(ctx, name)
	if err != nil || !ok {
		return "", err
	}
	result := make([]byte, size)
	defer hkdfguard.Wipe(result)
	n, err := protected.Decrypt(ctx, name, result)
	if err != nil {
		return "", err
	}
	return string(result[:n]), nil
}

func reveal(ring *dek.KeyRing, name, value string) (string, error) {
	purpose, err := hkdfguard.ConfigurationPurpose(name)
	if err != nil {
		return "", err
	}
	protector, err := ring.CreateProtector(purpose)
	if err != nil {
		return "", err
	}
	size, err := protector.MaxDecryptedLength(ctx, value)
	if err != nil {
		return "", err
	}
	result := make([]byte, size)
	defer hkdfguard.Wipe(result)
	n, err := protector.Decrypt(ctx, value, result)
	if err != nil {
		return "", err
	}
	return string(result[:n]), nil
}

// tamper flips one bit in the last byte (the authentication tag) of a formatted value.
func tamper(value string) (string, error) {
	if !strings.HasPrefix(value, formatPrefix) {
		return "", errors.New("not an enc::v<version>::<base64> value")
	}
	cut := strings.Index(value[len(formatPrefix):], "::")
	if cut < 0 {
		return "", errors.New("not an enc::v<version>::<base64> value")
	}
	head := value[:len(formatPrefix)+cut+2]
	body, err := base64.StdEncoding.DecodeString(value[len(head):])
	if err != nil {
		return "", err
	}
	body[len(body)-1] ^= 0x01
	return head + base64.StdEncoding.EncodeToString(body), nil
}

type checker struct{ passed, failed int }

func (c *checker) check(ok bool, format string, args ...any) {
	if ok {
		c.passed++
		return
	}
	c.fail(format, args...)
}

func (c *checker) fail(format string, args ...any) {
	c.failed++
	fmt.Printf("FAIL "+format+"\n", args...)
}

func (c *checker) result(what string) error {
	if c.failed > 0 {
		return fmt.Errorf("%d of %d checks failed reading %s", c.failed, c.passed+c.failed, what)
	}
	fmt.Printf("OK %d checks passed reading %s\n", c.passed, what)
	return nil
}
