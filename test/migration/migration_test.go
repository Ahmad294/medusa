//go:build migration

// Package migration is an end-to-end test of a real migration: it seeds a
// HashiCorp Vault source with edge cases, runs the medusa binary to export
// and import them into an OpenBao target, and compares both sides.
//
// It only builds with -tags migration and needs two running servers; see
// test/migration/run.sh, which starts them and runs this test.
//
// Every case states the behaviour a correct migration must have. Cases that
// main does not meet yet carry a knownBug marker naming the finding and the
// PR expected to fix it (see the table in README.md). A known bug must still
// fail, and fail only with its documented symptoms: if it starts to pass,
// the test fails until the marker is removed, so a fix is always recorded
// and can never regress silently.
package migration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/vault/api"
)

// env holds the connection details, read from the environment.
type env struct {
	bin      string
	src, dst server
	// insecureHTTP passes --allow-insecure-http to every medusa run, for
	// plain-HTTP servers that are not on loopback.
	insecureHTTP bool
}

type server struct {
	name   string
	addr   string
	token  string
	client *api.Client
	// caCert is the CA certificate file that verifies the server's TLS
	// certificate, or "" for the system roots.
	caCert string
}

// knownBug marks a case that main does not pass yet.
type knownBug struct {
	finding int    // finding number, as in README.md
	fixedBy string // the PR expected to fix it
	// symptoms are what the bug causes today. Every problem the case
	// reports must contain one of them, so a new problem hiding behind a
	// known bug still fails the test.
	symptoms []string
	// formats limits the bug to these export formats. Empty means all.
	formats []string
}

// bugFor returns the case's known bug if it applies to format.
func (c *testCase) bugFor(format string) *knownBug {
	if c.bug == nil || len(c.bug.formats) == 0 {
		return c.bug
	}
	for _, f := range c.bug.formats {
		if f == format {
			return c.bug
		}
	}
	return nil
}

type testCase struct {
	name string
	// mount is the KV mount the case uses on both sides, and kv its engine
	// version: 1 or 2.
	mount string
	kv    int
	// formats lists the export formats to run the case with. Empty means
	// yaml and json.
	formats []string
	// seed writes the case's source data below root on the source server.
	seed func(t *testing.T, e *env, c *testCase, root string)
	// run migrates root and returns nil if the result is correct. Setup
	// problems must call t.Fatal, never return an error, so that a broken
	// harness is not mistaken for a known bug.
	run func(t *testing.T, e *env, c *testCase, root, format string) error
	bug *knownBug
}

func TestMigration(t *testing.T) {
	e := loadEnv(t)
	for _, s := range []*server{&e.src, &e.dst} {
		enableMount(t, s, "kv1", 1)
		enableMount(t, s, "team/kv", 2)
		// A dedicated mount for the case that sets cas_required on it.
		enableMount(t, s, "casreq", 2)
	}

	// A fresh prefix per run, so re-running against the same servers never
	// sees data from an earlier run.
	run := "medusa-mig-" + randomHex(t, 4)
	t.Logf("source %s (%s), target %s (%s), prefix %s", e.src.name, e.src.addr, e.dst.name, e.dst.addr, run)

	type result struct{ name, status string }
	var results []result

	for _, c := range cases() {
		formats := c.formats
		if len(formats) == 0 {
			formats = []string{"yaml", "json"}
		}
		for _, format := range formats {
			c, format := c, format
			name := c.name + "/" + format
			root := run + "/" + format + "/" + c.name
			status := "" // stays empty if -run filters the case out
			t.Run(name, func(t *testing.T) {
				status = "FAIL"
				c.seed(t, e, &c, root)
				err := withLeaks(t, c.run(t, e, &c, root, format))
				bug := c.bugFor(format)
				switch {
				case bug == nil && err != nil:
					t.Fatalf("migration is wrong: %v", err)
				case bug == nil:
					status = "PASS"
				case err == nil:
					t.Fatalf("known bug (finding %d, %s) no longer reproduces: remove the knownBug marker from case %q", bug.finding, bug.fixedBy, c.name)
				case !onlySymptoms(err, bug.symptoms):
					t.Fatalf("known bug (finding %d) fails for a different reason than documented.\nwant only: %q\ngot: %v", bug.finding, bug.symptoms, err)
				default:
					status = fmt.Sprintf("KNOWN BUG (finding %d, %s)", bug.finding, bug.fixedBy)
					t.Logf("%s: %v", status, err)
				}
			})
			if status != "" {
				results = append(results, result{name, status})
			}
		}
	}

	var b strings.Builder
	b.WriteString("\nMigration summary\n")
	for _, r := range results {
		fmt.Fprintf(&b, "  %-32s %s\n", r.name, r.status)
	}
	t.Log(b.String())
}

// cases is the edge-case corpus. Paths are relative to the case root.
func cases() []testCase {
	return []testCase{
		// --- Behaviour that works today and must keep working. ---
		{
			name: "types", mount: "secret", kv: 2,
			seed: seedSecrets(map[string]string{
				"s": `{"int":123,"neg":-7,"float":1.5,"bool":true,"str_num":"0123","word_on":"on","nested":{"a":{"b":1}},"list":["x",2]}`,
			}),
			run: roundTrip(nil, nil),
		},
		{
			name: "tree", mount: "secret", kv: 2,
			seed: seedSecrets(map[string]string{
				"a/b/c/d/e": `{"deep":"1"}`,
				"a/b":       `{"k":"secret-next-to-folder"}`,
				"a/b/x":     `{"k":"2"}`,
				"a/y":       `{"k":"3"}`,
				"top":       `{"k":"4"}`,
			}),
			run: roundTrip(nil, nil),
		},
		{
			// Vault's KV v2 rounds integers above 2^53 when it stores them,
			// so the source already holds the rounded value; Medusa must
			// carry that value over unchanged.
			name: "big-int-kv2", mount: "secret", kv: 2,
			seed: seedSecrets(map[string]string{"s": `{"big":12345678901234567890,"above_2_53":9007199254740993}`}),
			run:  roundTrip(nil, nil),
		},
		{
			name: "nested-mount", mount: "team/kv", kv: 2,
			seed: seedSecrets(map[string]string{"app/cfg": `{"a":"b"}`}),
			run:  roundTrip(nil, nil),
		},
		{
			name: "kv1-explicit", mount: "kv1", kv: 1,
			seed: seedSecrets(map[string]string{"app/cfg": `{"pw":"kv1-value"}`, "other": `{"x":"y"}`}),
			run:  roundTrip([]string{"-m", "kv1"}, []string{"-m", "kv1"}),
		},
		{
			name: "encrypted", mount: "secret", kv: 2, formats: []string{"yaml"},
			seed: seedSecrets(map[string]string{"app/db": `{"user":"u","password":"p"}`}),
			run:  encryptedRoundTrip,
		},
		{
			// An encrypted file read without --decrypt must be refused, not
			// imported (or verified) as one legacy secret.
			name: "encrypted-without-decrypt", mount: "secret", kv: 2, formats: []string{"yaml"},
			seed: seedSecrets(map[string]string{"app/db": `{"user":"dummy-enc-user","password":"dummy-enc-pass"}`}),
			run:  encryptedWithoutDecrypt,
		},
		{
			name: "unreadable", mount: "secret", kv: 2, formats: []string{"yaml"},
			seed: seedSecrets(map[string]string{"ok": `{"k":"v"}`, "no1": `{"k":"v"}`, "no2": `{"k":"v"}`}),
			run:  unreadable,
		},
		{
			name: "errors-to-stderr", mount: "secret", kv: 2, formats: []string{"yaml"},
			seed: func(*testing.T, *env, *testCase, string) {},
			run:  errorsToStderr,
		},
		{
			name: "kv1-import-autodetect", mount: "kv1", kv: 1,
			seed: seedSecrets(map[string]string{"app/cfg": `{"pw":"kv1-value"}`}),
			// No -m on import: the engine version must come from the mount.
			run: roundTrip([]string{"-m", "kv1"}, nil),
		},
		{
			name: "kv1-export-autodetect", mount: "kv1", kv: 1,
			seed: seedSecrets(map[string]string{"app/cfg": `{"pw":"kv1-value"}`}),
			// No -m on export.
			run: roundTrip(nil, []string{"-m", "kv1"}),
		},
		{
			name: "single-secret", mount: "secret", kv: 2, formats: []string{"yaml"},
			seed: seedSecrets(map[string]string{"only": `{"k":"single-value"}`}),
			run:  singleSecret,
		},
		{
			// A path can be a secret and a folder at the same time. Exporting
			// it must keep both.
			name: "path-is-secret-and-folder", mount: "secret", kv: 2,
			seed: seedSecrets(map[string]string{"both": `{"k":"v1"}`, "both/child": `{"z":"v2"}`}),
			run:  pathIsSecretAndFolder,
		},
		{
			// c/folder is a secret and the folder of c/folder/s.
			name: "secret-at-folder-path", mount: "secret", kv: 2,
			seed: seedSecrets(map[string]string{"c/folder": `{"k":"dummy-folder-secret"}`, "c/folder/s": `{"z":"dummy-child-secret"}`}),
			run:  secretAtFolderPath,
		},
		{
			name: "secret-at-folder-path-kv1", mount: "kv1", kv: 1,
			seed: seedSecrets(map[string]string{"c/folder": `{"k":"dummy-folder-secret"}`, "c/folder/s": `{"z":"dummy-child-secret"}`}),
			run:  secretAtFolderPath,
		},
		{
			// OpenBao's KV v1 replaces a data key named "path" with the
			// secret's path, so such an import is refused as a whole.
			name: "kv1-path-key", mount: "kv1", kv: 1,
			seed: seedSecrets(map[string]string{"s": `{"path":"dummy-path-value","k":"dummy-other"}`, "t": `{"k":"dummy-plain"}`}),
			run:  kv1PathKey,
		},
		{
			name: "engine-type-mismatch", mount: "kv1", kv: 1, formats: []string{"yaml"},
			seed: seedSecrets(map[string]string{"app/cfg": `{"pw":"kv1-value"}`}),
			run:  engineTypeMismatch,
		},
		{
			name: "verify-detects-drift", mount: "secret", kv: 2,
			seed: func(t *testing.T, e *env, c *testCase, root string) {
				seedSecrets(map[string]string{
					"changed":  `{"k":"seed-value-1","same":"s"}`,
					"removed":  `{"k":"seed-value-2"}`,
					"kept":     `{"k":"seed-value-3"}`,
					"nested/x": `{"k":"seed-value-4"}`,
					"gone":     `{"v":"seed-value-5"}`,
				})(t, e, c, root)
				if _, err := e.src.client.Logical().Delete("secret/data/" + root + "/gone"); err != nil {
					t.Fatalf("soft delete: %v", err)
				}
			},
			run: verifyDetectsDrift,
		},
		{
			// KV v1 stores numbers exactly. The YAML export turns integers
			// beyond the int64 range into floats; JSON keeps them.
			name: "big-int-kv1", mount: "kv1", kv: 1,
			seed: seedSecrets(map[string]string{"s": `{"big":12345678901234567890,"above_2_53":9007199254740993}`}),
			run:  roundTrip([]string{"-m", "kv1"}, []string{"-m", "kv1"}),
		},
		{
			name: "null", mount: "secret", kv: 2,
			seed: seedSecrets(map[string]string{"s": `{"n":null,"k":"v"}`}),
			run:  roundTrip(nil, nil),
		},
		{
			name: "empty-secret", mount: "secret", kv: 2,
			seed: seedSecrets(map[string]string{"empty": `{}`, "full": `{"k":"v"}`}),
			run:  roundTrip(nil, nil),
		},
		{
			name: "folder-collision", mount: "secret", kv: 2,
			seed: seedSecrets(map[string]string{
				"both":       `{"k":"v","child":"scalar-in-secret"}`,
				"both/child": `{"z":"in-child"}`,
			}),
			run: roundTrip(nil, nil),
		},
		{
			name: "json-object-invalid", mount: "secret", kv: 2,
			seed: seedSecrets(map[string]string{"s": `{"json-object":"not json","other":"x"}`}),
			run:  roundTrip(nil, nil),
		},
		{
			name: "json-object-valid", mount: "secret", kv: 2,
			seed: seedSecrets(map[string]string{"s": `{"json-object":"{\"a\":1}","other":"x"}`}),
			run:  roundTrip(nil, nil),
		},
		{
			name: "soft-deleted", mount: "secret", kv: 2,
			seed: func(t *testing.T, e *env, c *testCase, root string) {
				seedSecrets(map[string]string{"gone": `{"v":"one"}`, "kept": `{"k":"v"}`})(t, e, c, root)
				writeKV(t, &e.src, "secret", 2, root+"/gone", `{"v":"two"}`)
				// Soft delete: the latest version is marked deleted.
				if _, err := e.src.client.Logical().Delete("secret/data/" + root + "/gone"); err != nil {
					t.Fatalf("soft delete: %v", err)
				}
			},
			run: softDeleted,
		},
		{
			// An export file written by Medusa before format version 2.
			name: "legacy-file", mount: "secret", kv: 2, formats: []string{"yaml"},
			seed: func(*testing.T, *env, *testCase, string) {},
			run:  legacyFile,
		},

		{
			name: "existing-target", mount: "secret", kv: 2,
			seed: seedSecrets(map[string]string{"s": `{"v":"from-source-1"}`, "new": `{"v":"from-source-2"}`, "deleted": `{"v":"from-source-3"}`, "metaonly": `{"v":"from-source-4"}`}),
			run:  existingTarget,
		},
		{
			name: "existing-target-kv1", mount: "kv1", kv: 1, formats: []string{"yaml"},
			seed: seedSecrets(map[string]string{"s": `{"v":"from-source-1"}`, "new": `{"v":"from-source-2"}`}),
			run:  existingTarget,
		},
		{
			name: "overwrite-cas-required", mount: "casreq", kv: 2,
			seed: seedSecrets(map[string]string{"s": `{"v":"from-source-1"}`, "new": `{"v":"from-source-2"}`}),
			run:  overwriteCASRequired,
		},

		{
			name: "kv2-metadata", mount: "secret", kv: 2,
			seed: func(t *testing.T, e *env, c *testCase, root string) {
				// The data is written before the metadata: once cas_required
				// is set, writes without check-and-set are refused.
				seedSecrets(map[string]string{"s": `{"v":"1"}`, "plain": `{"v":"2"}`})(t, e, c, root)
				meta := `{"custom_metadata":{"owner":"payments","ticket":"SEC-1"},"max_versions":5,"cas_required":true,"delete_version_after":"720h0m0s"}`
				writeRaw(t, &e.src, "secret/metadata/"+root+"/s", meta)
			},
			run: metadataCopied,
		},

		// --- Known bugs on main. Each states the correct behaviour. ---
		// None left: every finding of the phase 2 plan is fixed.
	}
}

// problems is a list of independent things wrong with a migration.
type problems []string

func (p problems) Error() string { return strings.Join(p, "; ") }

// err returns nil if there are no problems.
func (p problems) err() error {
	if len(p) == 0 {
		return nil
	}
	return p
}

// onlySymptoms reports whether every problem in err matches a symptom.
func onlySymptoms(err error, symptoms []string) bool {
	list := problems{err.Error()}
	var ps problems
	if errors.As(err, &ps) {
		list = ps
	}
	for _, p := range list {
		matched := false
		for _, s := range symptoms {
			if strings.Contains(p, s) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// --------------------------------------------------------------- leaks

// leaks remembers the string values each case writes as secret data, and
// which medusa runs of that case printed one. Every export goes to a file
// with --output, so a value on stdout or stderr is always a leak. Cases run
// one at a time; the mutex only guards against a future t.Parallel.
var leaks = struct {
	sync.Mutex
	values  map[string][]string // test name -> secret values
	printed map[string][]string // test name -> problems
}{values: map[string][]string{}, printed: map[string][]string{}}

// minLeakLen skips short values such as "v" or "1", which appear in any
// output by chance.
const minLeakLen = 4

// runPrefix matches the random per-run path prefix, which is removed from
// output before it is searched, so a path never matches a value by chance.
var runPrefix = regexp.MustCompile(`medusa-mig-[0-9a-f]+`)

// rememberSecret records the string values of a secret written for t.
func rememberSecret(t *testing.T, data string) {
	var walk func(v interface{})
	var found []string
	walk = func(v interface{}) {
		switch v := v.(type) {
		case string:
			if len(v) >= minLeakLen {
				found = append(found, v)
			}
		case map[string]interface{}:
			for _, x := range v {
				walk(x)
			}
		case []interface{}:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(mustJSON(t, data))
	leaks.Lock()
	defer leaks.Unlock()
	leaks.values[t.Name()] = append(leaks.values[t.Name()], found...)
}

// checkLeaks records a problem when the output of a medusa run of t
// contains one of t's secret values. The value itself is never printed.
func checkLeaks(t *testing.T, subcommand, out string) {
	out = runPrefix.ReplaceAllString(out, "")
	leaks.Lock()
	defer leaks.Unlock()
	for _, v := range leaks.values[t.Name()] {
		if strings.Contains(out, v) {
			p := "secret value printed by medusa " + subcommand
			for _, seen := range leaks.printed[t.Name()] {
				if seen == p {
					return
				}
			}
			leaks.printed[t.Name()] = append(leaks.printed[t.Name()], p)
			return
		}
	}
}

// withLeaks adds the leaks found during t to err. They are never a known
// bug's symptom, so a case that prints a secret always fails.
func withLeaks(t *testing.T, err error) error {
	leaks.Lock()
	printed := leaks.printed[t.Name()]
	leaks.Unlock()
	if len(printed) == 0 {
		return err
	}
	var ps problems
	if err != nil && !errors.As(err, &ps) {
		ps = problems{err.Error()}
	}
	return append(append(problems{}, ps...), printed...)
}

// ---------------------------------------------------------------- runners

// roundTrip exports root from the source and imports it into the same path
// on the target, then requires both trees to be identical.
func roundTrip(exportArgs, importArgs []string) func(*testing.T, *env, *testCase, string, string) error {
	return func(t *testing.T, e *env, c *testCase, root, format string) error {
		// The export keeps every path relative to the mount, so the file is
		// imported at the mount itself.
		file, err := export(t, e, c.mount+"/"+root, format, exportArgs...)
		if err != nil {
			return err
		}
		if err := importFile(t, e, c.mount, file, importArgs...); err != nil {
			return err
		}
		if err := compareTrees(t, e, c, root); err != nil {
			return err
		}
		return verifyBothSides(t, e, c, file)
	}
}

// verifyBothSides runs medusa verify with the export file against the
// target and the source. Both must match: the trees were just compared
// equal, so any report is a bug in verify.
func verifyBothSides(t *testing.T, e *env, c *testCase, file string, extra ...string) error {
	var ps problems
	for _, s := range []*server{&e.dst, &e.src} {
		res := medusa(t, e, s, append([]string{"verify", c.mount, file}, extra...)...)
		if res.code != 0 {
			ps = append(ps, fmt.Sprintf("verify against the %s failed (exit %d): %s", s.name, res.code, firstLine(res.stdout+res.stderr)))
		}
	}
	return ps.err()
}

func encryptedWithoutDecrypt(t *testing.T, e *env, c *testCase, root, format string) error {
	dir := t.TempDir()
	encPub := filepath.Join(dir, "enc.pub")
	sig := filepath.Join(dir, "sig.pem")
	for _, k := range [][2]string{{filepath.Join(dir, "enc.pem"), encPub}, {sig, filepath.Join(dir, "sig.pub")}} {
		openssl(t, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", k[0])
		openssl(t, "rsa", "-in", k[0], "-pubout", "-out", k[1])
	}
	file, err := export(t, e, c.mount+"/"+root, format, "--encrypt", "--public-key", encPub, "--signing-key", sig)
	if err != nil {
		return err
	}
	var ps problems
	// Imported below root, so anything written shows up in the target tree.
	target := c.mount + "/" + root + "/forgot"
	for _, sub := range []string{"import", "verify"} {
		res := medusa(t, e, &e.dst, sub, target, file)
		if res.code == 0 {
			ps = append(ps, sub+" of an encrypted file without --decrypt exited 0")
		}
		if !strings.Contains(res.stderr, "encrypted Medusa export: add --decrypt") {
			ps = append(ps, fmt.Sprintf("%s did not say the file is encrypted: %q", sub, oneLine(res.stderr)))
		}
	}
	if tree := readTree(t, &e.dst, c.mount, c.kv, root); len(tree) > 0 {
		ps = append(ps, "secrets were written although the file was not decrypted")
	}
	return ps.err()
}

func encryptedRoundTrip(t *testing.T, e *env, c *testCase, root, format string) error {
	dir := t.TempDir()
	enc := filepath.Join(dir, "enc.pem")
	encPub := filepath.Join(dir, "enc.pub")
	sig := filepath.Join(dir, "sig.pem")
	sigPub := filepath.Join(dir, "sig.pub")
	for _, k := range [][2]string{{enc, encPub}, {sig, sigPub}} {
		openssl(t, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", k[0])
		openssl(t, "rsa", "-in", k[0], "-pubout", "-out", k[1])
	}
	file, err := export(t, e, c.mount+"/"+root, format, "--encrypt", "--public-key", encPub, "--signing-key", sig)
	if err != nil {
		return err
	}
	if err := importFile(t, e, c.mount, file, "--decrypt", "--private-key", enc, "--verify-key", sigPub); err != nil {
		return err
	}
	if err := compareTrees(t, e, c, root); err != nil {
		return err
	}
	return verifyBothSides(t, e, c, file, "--decrypt", "--private-key", enc, "--verify-key", sigPub)
}

// verifyDetectsDrift imports an export, then changes the target: one secret
// gets a new value, one is removed, one is added, and a secret that was
// deleted at the source is written back. verify must report exactly these,
// without printing any value.
func verifyDetectsDrift(t *testing.T, e *env, c *testCase, root, format string) error {
	file, err := export(t, e, c.mount+"/"+root, format)
	if err != nil {
		return err
	}
	if err := importFile(t, e, c.mount, file); err != nil {
		return err
	}

	writeKV(t, &e.dst, c.mount, c.kv, root+"/changed", `{"k":"drift-value-changed","same":"s"}`)
	if _, err := e.dst.client.Logical().Delete(c.mount + "/metadata/" + root + "/removed"); err != nil {
		t.Fatalf("delete on target: %v", err)
	}
	writeKV(t, &e.dst, c.mount, c.kv, root+"/added", `{"k":"drift-value-added"}`)
	writeKV(t, &e.dst, c.mount, c.kv, root+"/gone", `{"v":"drift-value-back"}`)

	res := medusa(t, e, &e.dst, "verify", c.mount, file)
	var ps problems
	if res.code == 0 {
		ps = append(ps, "verify exited 0 although the target drifted")
	}
	want := []string{
		"EXTRA      " + c.mount + "/" + root + "/added",
		"DIFFERENT  " + c.mount + "/" + root + "/changed  (keys: k)",
		"EXTRA      " + c.mount + "/" + root + "/gone  (left out by the export (latest version is deleted) but present on the server)",
		"MISSING    " + c.mount + "/" + root + "/removed",
		"4 secret(s) checked: 2 matched, 1 missing, 1 different, 2 extra",
	}
	if got := strings.TrimSpace(res.stdout); got != strings.Join(want, "\n") {
		ps = append(ps, fmt.Sprintf("unexpected verify report:\n%s", got))
	}
	if strings.Contains(res.stdout+res.stderr, "drift-value") || strings.Contains(res.stdout+res.stderr, "seed-value") {
		ps = append(ps, "verify printed a secret value")
	}
	return ps.err()
}

// softDeleted requires a secret whose latest version is deleted to stay out
// of the target (it is unreadable at the source too), and to be reported so
// it does not vanish without a record.
func softDeleted(t *testing.T, e *env, c *testCase, root, format string) error {
	file, out, err := exportOut(t, e, c.mount+"/"+root, format)
	if err != nil {
		return err
	}
	if err := importFile(t, e, c.mount, file); err != nil {
		return err
	}
	var ps problems
	if err := compareTrees(t, e, c, root); err != nil {
		ps = append(ps, err.Error())
	}
	if _, ok := readKV(t, &e.dst, c.mount, c.kv, root+"/gone"); ok {
		ps = append(ps, "soft-deleted secret was brought back in the target")
	}
	if !strings.Contains(out.stderr, root+"/gone") {
		ps = append(ps, "soft-deleted secret left out but not reported on stderr")
	}
	return ps.err()
}

func singleSecret(t *testing.T, e *env, c *testCase, root, format string) error {
	file, out, err := exportOut(t, e, c.mount+"/"+root+"/only", format)
	if err != nil {
		return err
	}
	if !strings.Contains(out.file, "single-value") {
		return errors.New("export of a single secret does not contain its value")
	}
	if err := importFile(t, e, c.mount, file); err != nil {
		return err
	}
	return compareTrees(t, e, c, root)
}

// pathIsSecretAndFolder exports root/both, which is a secret and the folder
// of root/both/child. Both secrets must arrive.
func pathIsSecretAndFolder(t *testing.T, e *env, c *testCase, root, format string) error {
	file, err := export(t, e, c.mount+"/"+root+"/both", format)
	if err != nil {
		return err
	}
	if err := importFile(t, e, c.mount, file); err != nil {
		return err
	}
	return compareTrees(t, e, c, root)
}

// secretAtFolderPath exports root/c/folder, which is a secret and a folder.
// Both secrets must arrive.
func secretAtFolderPath(t *testing.T, e *env, c *testCase, root, format string) error {
	file, err := export(t, e, c.mount+"/"+root+"/c/folder", format)
	if err != nil {
		return err
	}
	if err := importFile(t, e, c.mount, file); err != nil {
		return err
	}
	return compareTrees(t, e, c, root)
}

// kv1PathKey imports a secret with a top-level "path" key into KV v1. The
// import must be refused, name the secret and write nothing.
func kv1PathKey(t *testing.T, e *env, c *testCase, root, format string) error {
	file, err := export(t, e, c.mount+"/"+root, format)
	if err != nil {
		return err
	}
	res := medusa(t, e, &e.dst, "import", c.mount, file)
	var ps problems
	if res.code == 0 {
		ps = append(ps, "import of a \"path\" key into KV v1 exited 0")
	}
	if want := `KV v1 cannot store a top-level key named "path"`; !strings.Contains(res.stderr, want) || !strings.Contains(res.stderr, c.mount+"/"+root+"/s") {
		ps = append(ps, fmt.Sprintf("refusal does not name the secret: %q", oneLine(res.stderr)))
	}
	if strings.Contains(res.stderr, c.mount+"/"+root+"/t") {
		ps = append(ps, "refusal names a secret without a \"path\" key")
	}
	if tree := readTree(t, &e.dst, c.mount, c.kv, root); len(tree) > 0 {
		ps = append(ps, "secrets were written despite the refusal")
	}
	return ps.err()
}

// engineTypeMismatch imports with -m kv2 into a KV v1 mount. The import must
// be refused and write nothing.
func engineTypeMismatch(t *testing.T, e *env, c *testCase, root, format string) error {
	file, err := export(t, e, c.mount+"/"+root, format)
	if err != nil {
		return err
	}
	res := medusa(t, e, &e.dst, "import", c.mount, file, "-m", "kv2")
	var ps problems
	if res.code == 0 {
		ps = append(ps, "import with a wrong --engine-type exited 0")
	}
	if !strings.Contains(res.stderr, "does not match mount") {
		ps = append(ps, fmt.Sprintf("no mismatch error on stderr: %q", firstLine(res.stderr)))
	}
	if tree := readTree(t, &e.dst, c.mount, c.kv, root); len(tree) > 0 {
		ps = append(ps, "secrets were written despite the mismatch")
	}
	if stray := readTree(t, &e.dst, c.mount, 1, "data/"+root); len(stray) > 0 {
		ps = append(ps, "secrets were written below data/ despite the mismatch")
	}
	return ps.err()
}

// legacyFile imports a nested file in the format Medusa wrote before
// format version 2, including a "json-object" entry, which in that format
// holds a whole secret as a JSON string.
func legacyFile(t *testing.T, e *env, c *testCase, root, format string) error {
	nested := map[string]interface{}{
		"app": map[string]interface{}{"db": map[string]interface{}{"user": "u", "port": 5432}},
		"jo":  map[string]interface{}{"json-object": `{"a":{"b":1},"list":[1,"x"]}`},
	}
	parts := strings.Split(root, "/")
	for i := len(parts) - 1; i >= 0; i-- {
		nested = map[string]interface{}{parts[i]: nested}
	}
	body, err := json.Marshal(nested)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "legacy.json")
	if err := os.WriteFile(file, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := importFile(t, e, c.mount, file); err != nil {
		return err
	}
	var ps problems
	for p, want := range map[string]string{
		"app/db": `{"user":"u","port":5432}`,
		"jo":     `{"a":{"b":1},"list":[1,"x"]}`,
	} {
		got, ok := readKV(t, &e.dst, c.mount, c.kv, root+"/"+p)
		if !ok {
			ps = append(ps, "missing in target: "+p)
		} else if !reflect.DeepEqual(got, mustJSON(t, want)) {
			ps = append(ps, fmt.Sprintf("different value at %s: want %s, target %s", p, want, toJSON(got)))
		}
	}
	return ps.err()
}

// unreadable exports a folder with a token that may not read two of its
// secrets. The export must fail, write nothing, and name both paths.
func unreadable(t *testing.T, e *env, c *testCase, root, format string) error {
	policy := "medusa-mig-" + randomHex(t, 4)
	rules := fmt.Sprintf(`
path "secret/data/%[1]s/*" { capabilities = ["read"] }
path "secret/metadata/%[1]s" { capabilities = ["list"] }
path "secret/metadata/%[1]s/*" { capabilities = ["list", "read"] }
path "secret/data/%[1]s/no1" { capabilities = ["deny"] }
path "secret/data/%[1]s/no2" { capabilities = ["deny"] }
`, root)
	if err := e.src.client.Sys().PutPolicy(policy, rules); err != nil {
		t.Fatalf("put policy: %v", err)
	}
	t.Cleanup(func() {
		if err := e.src.client.Sys().DeletePolicy(policy); err != nil {
			t.Logf("delete policy %s: %v", policy, err)
		}
	})
	tok, err := e.src.client.Auth().Token().Create(&api.TokenCreateRequest{Policies: []string{policy}, TTL: "10m"})
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	t.Cleanup(func() {
		// The token is not printed: the error would only name the call.
		if err := e.src.client.Auth().Token().RevokeOrphan(tok.Auth.ClientToken); err != nil {
			t.Log("revoke the restricted token failed")
		}
	})
	restricted := e.src
	restricted.token = tok.Auth.ClientToken

	out := filepath.Join(t.TempDir(), "export.out")
	res := medusa(t, e, &restricted, "export", c.mount+"/"+root, "--format", format, "--output", out)
	var ps problems
	if res.code == 0 {
		ps = append(ps, "export exited 0 although two secrets were unreadable")
	}
	if _, err := os.Stat(out); err == nil {
		ps = append(ps, "export wrote a file although it failed")
	}
	for _, p := range []string{"no1", "no2"} {
		if !strings.Contains(res.stderr, root+"/"+p) {
			ps = append(ps, fmt.Sprintf("error output does not name unreadable path %s/%s", root, p))
		}
	}
	return ps.err()
}

// errorsToStderr requires errors on stderr only, without the usage text.
func errorsToStderr(t *testing.T, e *env, c *testCase, root, format string) error {
	missing := filepath.Join(t.TempDir(), "does-not-exist.yaml")
	res := medusa(t, e, &e.dst, "import", c.mount+"/"+root, missing)
	if res.code == 0 {
		t.Fatalf("import of a missing file exited 0")
	}
	var ps problems
	if strings.TrimSpace(res.stdout) != "" {
		ps = append(ps, fmt.Sprintf("error written to stdout: %q", firstLine(res.stdout)))
	}
	if strings.Contains(res.stdout+res.stderr, "Usage:") {
		ps = append(ps, "usage text printed after an error")
	}
	if strings.TrimSpace(res.stderr) == "" {
		ps = append(ps, "no error message on stderr")
	}
	return ps.err()
}

// existingTarget imports into a target that already has some of the
// secrets. On the target, "s" holds another value, "deleted" (KV v2 only)
// has its latest version deleted, and "new" is a folder, not a secret.
//
// By default the import must refuse, list the existing secrets without
// values, and write nothing. A dry run must write nothing. skip must write
// only "new" and leave the others alone, and overwrite must replace them.
func existingTarget(t *testing.T, e *env, c *testCase, root, format string) error {
	const targetValue = `{"v":"already-in-target"}`
	writeKV(t, &e.dst, c.mount, c.kv, root+"/s", targetValue)
	writeKV(t, &e.dst, c.mount, c.kv, root+"/new/child", `{"v":"child"}`)
	clashes := []string{c.mount + "/" + root + "/s"}
	if c.kv == 2 {
		writeKV(t, &e.dst, c.mount, c.kv, root+"/deleted", targetValue)
		if _, err := e.dst.client.Logical().Delete(c.mount + "/data/" + root + "/deleted"); err != nil {
			t.Fatalf("soft delete on target: %v", err)
		}
		clashes = append([]string{c.mount + "/" + root + "/deleted"}, clashes...)
		// A path with metadata but no version has no value to keep: it
		// is not a clash, and every mode writes it.
		seedMetadataOnly(t, e, c, root+"/metaonly")
	}
	file, err := export(t, e, c.mount+"/"+root, format)
	if err != nil {
		return err
	}

	var ps problems
	unchanged := func(step string) {
		if d, _ := readKV(t, &e.dst, c.mount, c.kv, root+"/s"); !reflect.DeepEqual(d, mustJSON(t, targetValue)) {
			ps = append(ps, step+": existing target secret was changed")
		}
		if c.kv == 2 {
			if _, ok := readKV(t, &e.dst, c.mount, c.kv, root+"/deleted"); ok {
				ps = append(ps, step+": a target secret whose latest version is deleted was written")
			}
		}
	}
	noValues := func(step string, res output) {
		if strings.Contains(res.stdout+res.stderr, "from-source") || strings.Contains(res.stdout+res.stderr, "already-in-target") {
			ps = append(ps, step+": a secret value was printed")
		}
	}

	res := medusa(t, e, &e.dst, "import", c.mount, file)
	if res.code == 0 {
		ps = append(ps, "import exited 0 although target secrets already existed")
	}
	if want := fmt.Sprintf("%d secret(s) already exist on the server:\n  %s\n", len(clashes), strings.Join(clashes, "\n  ")); !strings.Contains(res.stderr, want) {
		ps = append(ps, "import did not list exactly the existing secrets: "+firstLine(res.stderr))
	}
	noValues("import", res)
	unchanged("import")
	if _, ok := readKV(t, &e.dst, c.mount, c.kv, root+"/new"); ok {
		ps = append(ps, "other secrets were written although the import was refused")
	}

	for _, mode := range []string{"fail", "skip", "overwrite"} {
		res = medusa(t, e, &e.dst, "import", c.mount, file, "--dry-run", "--if-exists="+mode)
		if (res.code == 0) != (mode != "fail") {
			ps = append(ps, fmt.Sprintf("dry run with %s exited %d", mode, res.code))
		}
		noValues("dry run", res)
		unchanged("dry run with " + mode)
		if _, ok := readKV(t, &e.dst, c.mount, c.kv, root+"/new"); ok {
			ps = append(ps, "dry run with "+mode+" wrote a secret")
		}
	}

	res = medusa(t, e, &e.dst, "import", c.mount, file, "--if-exists=skip")
	if res.code != 0 {
		ps = append(ps, "import with skip failed: "+firstLine(res.stderr))
	}
	noValues("skip", res)
	unchanged("skip")
	if c.kv == 2 {
		ps = append(ps, metadataOnlyWritten(t, e, c, root+"/metaonly", "skip", targetCustomMetadata)...)
		// Back to metadata only, so overwrite must create it too.
		if _, err := e.dst.client.Logical().Delete(c.mount + "/metadata/" + root + "/metaonly"); err != nil {
			t.Fatalf("delete metadata on target: %v", err)
		}
		seedMetadataOnly(t, e, c, root+"/metaonly")
	}
	if d, _ := readKV(t, &e.dst, c.mount, c.kv, root+"/new"); !reflect.DeepEqual(d, mustJSON(t, `{"v":"from-source-2"}`)) {
		ps = append(ps, "import with skip did not write the new secret")
	}
	if d, _ := readKV(t, &e.dst, c.mount, c.kv, root+"/new/child"); !reflect.DeepEqual(d, mustJSON(t, `{"v":"child"}`)) {
		ps = append(ps, "a target secret below a same-named folder changed")
	}

	res = medusa(t, e, &e.dst, "import", c.mount, file, "--if-exists=overwrite")
	if res.code != 0 {
		ps = append(ps, "import with overwrite failed: "+firstLine(res.stderr))
	}
	if d, _ := readKV(t, &e.dst, c.mount, c.kv, root+"/s"); !reflect.DeepEqual(d, mustJSON(t, `{"v":"from-source-1"}`)) {
		ps = append(ps, "import with overwrite did not replace the existing secret")
	}
	if c.kv == 2 {
		if d, _ := readKV(t, &e.dst, c.mount, c.kv, root+"/deleted"); !reflect.DeepEqual(d, mustJSON(t, `{"v":"from-source-3"}`)) {
			ps = append(ps, "import with overwrite did not replace the deleted secret")
		}
		// overwrite makes the metadata match the file, which has none.
		ps = append(ps, metadataOnlyWritten(t, e, c, root+"/metaonly", "overwrite", nil)...)

		// Medusa recognises a refused check-and-set by the server's
		// message. Both servers must still word it the same way.
		for _, srv := range []*server{&e.src, &e.dst} {
			_, err := srv.client.Logical().Write(c.mount+"/data/"+root+"/s", map[string]interface{}{
				"data": map[string]interface{}{"v": "x"}, "options": map[string]interface{}{"cas": 0},
			})
			if err == nil || !strings.Contains(err.Error(), "check-and-set parameter did not match") {
				ps = append(ps, fmt.Sprintf("the %s check-and-set refusal changed: %v", srv.name, err))
			}
		}
	}
	return ps.err()
}

// targetCustomMetadata is the custom metadata of the metadata-only paths
// seeded on the target.
var targetCustomMetadata = map[string]interface{}{"owner": "target-team"}

// seedMetadataOnly creates path on the target through the metadata
// endpoint only: it has custom metadata and current_version 0.
func seedMetadataOnly(t *testing.T, e *env, c *testCase, path string) {
	t.Helper()
	writeRaw(t, &e.dst, c.mount+"/metadata/"+path, `{"custom_metadata":`+toJSON(targetCustomMetadata)+`}`)
	if v := readMetadataField(t, &e.dst, c.mount, path, "current_version"); fmt.Sprint(v) != "0" {
		t.Fatalf("metadata-only seed has current_version %v", v)
	}
}

// metadataOnlyWritten checks that an import in mode wrote the source value
// to a path that had only metadata, and that its custom metadata is then
// want (nil: none).
func metadataOnlyWritten(t *testing.T, e *env, c *testCase, path, mode string, want map[string]interface{}) problems {
	var ps problems
	if d, _ := readKV(t, &e.dst, c.mount, c.kv, path); !reflect.DeepEqual(d, mustJSON(t, `{"v":"from-source-4"}`)) {
		ps = append(ps, "import with "+mode+" did not write the path that had only metadata")
	}
	got, _ := readMetadataField(t, &e.dst, c.mount, path, "custom_metadata").(map[string]interface{})
	if len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual(got, want)) {
		ps = append(ps, fmt.Sprintf("after import with %s the path that had only metadata has custom metadata %v, want %v", mode, got, want))
	}
	return ps
}

func readMetadataField(t *testing.T, s *server, mount, path, field string) interface{} {
	t.Helper()
	sec, err := s.client.Logical().Read(mount + "/metadata/" + path)
	if err != nil || sec == nil {
		t.Fatalf("read metadata %s on %s: %v", path, s.name, err)
	}
	return sec.Data[field]
}

// overwriteCASRequired imports with overwrite into a mount that requires
// check-and-set, onto an existing secret and a new one.
func overwriteCASRequired(t *testing.T, e *env, c *testCase, root, format string) error {
	writeRaw(t, &e.dst, c.mount+"/config", `{"cas_required":true}`)
	const targetValue = `{"v":"already-in-target"}`
	rememberSecret(t, targetValue)
	writeRaw(t, &e.dst, c.mount+"/data/"+root+"/s", `{"data":`+targetValue+`,"options":{"cas":0}}`)
	file, err := export(t, e, c.mount+"/"+root, format)
	if err != nil {
		return err
	}
	var ps problems
	if err := importFile(t, e, c.mount, file, "--if-exists=overwrite"); err != nil {
		ps = append(ps, err.Error())
	}
	for p, want := range map[string]string{"s": `{"v":"from-source-1"}`, "new": `{"v":"from-source-2"}`} {
		if d, _ := readKV(t, &e.dst, c.mount, c.kv, root+"/"+p); !reflect.DeepEqual(d, mustJSON(t, want)) {
			ps = append(ps, "overwrite on a mount that requires check-and-set did not write "+p)
		}
	}
	if len(ps) > 0 {
		return ps.err()
	}
	return verifyBothSides(t, e, c, file)
}

// metadataCopied migrates a secret with KV v2 metadata, including
// cas_required, and one without. Both must have the source's metadata on
// the target. Then the target drifts: verify must name the metadata field,
// and importing again with --if-exists=overwrite must restore it, also for
// the secret that requires check-and-set.
func metadataCopied(t *testing.T, e *env, c *testCase, root, format string) error {
	if err := roundTrip(nil, nil)(t, e, c, root, format); err != nil {
		return err
	}
	var ps problems
	same := func(step string) {
		for _, p := range []string{"s", "plain"} {
			want := readMetadata(t, &e.src, c.mount, root+"/"+p)
			if got := readMetadata(t, &e.dst, c.mount, root+"/"+p); !reflect.DeepEqual(want, got) {
				ps = append(ps, fmt.Sprintf("%s: metadata of %s differs: source %v, target %v", step, p, want, got))
			}
		}
	}
	same("import")

	// Both servers must still word the check-and-set refusals as Medusa
	// expects: s requires check-and-set on both now.
	for _, srv := range []*server{&e.src, &e.dst} {
		_, err := srv.client.Logical().Write(c.mount+"/data/"+root+"/s", map[string]interface{}{"data": map[string]interface{}{"v": "x"}})
		if err == nil || !strings.Contains(err.Error(), "check-and-set parameter required") {
			ps = append(ps, fmt.Sprintf("the %s refusal of a write without check-and-set changed: %v", srv.name, err))
		}
	}

	writeRaw(t, &e.dst, c.mount+"/metadata/"+root+"/plain", `{"custom_metadata":{"added":"on-target"},"max_versions":2}`)
	file, err := export(t, e, c.mount+"/"+root, format)
	if err != nil {
		return err
	}
	res := medusa(t, e, &e.dst, "verify", c.mount, file)
	if want := "DIFFERENT  " + c.mount + "/" + root + "/plain  (metadata: custom_metadata, max_versions)"; res.code == 0 || !strings.Contains(res.stdout, want) {
		ps = append(ps, "verify did not report the metadata drift: "+firstLine(res.stdout+res.stderr))
	}
	if strings.Contains(res.stdout+res.stderr, "on-target") {
		ps = append(ps, "verify printed a metadata value")
	}

	if err := importFile(t, e, c.mount, file, "--if-exists=overwrite"); err != nil {
		ps = append(ps, err.Error())
	}
	same("overwrite")
	if err := verifyBothSides(t, e, c, file); err != nil {
		ps = append(ps, err.Error())
	}
	return ps.err()
}

// --------------------------------------------------------------- medusa

type output struct {
	code           int
	stdout, stderr string
	file           string // content of --output, if any
}

// medusa runs the binary against s with a clean environment: no config
// file, no proxy, and the token passed in VAULT_TOKEN (not on the command
// line).
func medusa(t *testing.T, e *env, s *server, args ...string) output {
	t.Helper()
	home := t.TempDir()
	envv := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"USERPROFILE=" + home,
		"VAULT_ADDR=" + s.addr,
		"VAULT_TOKEN=" + s.token,
	}
	if runtime.GOOS == "windows" {
		envv = append(envv, "SYSTEMROOT="+os.Getenv("SYSTEMROOT"))
	}
	subcommand := ""
	if len(args) > 0 {
		subcommand = args[0]
	}
	if s.caCert != "" {
		args = append(args, "--ca-cert", s.caCert)
	}
	if e.insecureHTTP {
		args = append(args, "--allow-insecure-http")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.bin, args...) // #nosec G204 -- test binary chosen by the test runner
	cmd.Env = envv
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	res := output{stdout: stdout.String(), stderr: stderr.String()}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		res.code = exitErr.ExitCode()
	default:
		t.Fatalf("running medusa: %v", err)
	}
	checkLeaks(t, subcommand, res.stdout+res.stderr)
	return res
}

func export(t *testing.T, e *env, path, format string, extra ...string) (string, error) {
	file, _, err := exportOut(t, e, path, format, extra...)
	return file, err
}

// exportOut exports path from the source into a file and returns its path.
func exportOut(t *testing.T, e *env, path, format string, extra ...string) (string, output, error) {
	file := filepath.Join(t.TempDir(), "export."+format)
	args := append([]string{"export", path, "--format", format, "--output", file}, extra...)
	res := medusa(t, e, &e.src, args...)
	if res.code != 0 {
		return "", res, fmt.Errorf("export failed (exit %d): %s", res.code, oneLine(res.stdout+res.stderr))
	}
	data, err := os.ReadFile(file) // #nosec G304 -- file in the test's temp dir
	if err != nil {
		return "", res, fmt.Errorf("export exited 0 but wrote no file: %v", err)
	}
	res.file = string(data)
	return file, res, nil
}

func importFile(t *testing.T, e *env, path, file string, extra ...string) error {
	args := append([]string{"import", path, file}, extra...)
	res := medusa(t, e, &e.dst, args...)
	if res.code != 0 {
		return fmt.Errorf("import failed (exit %d): %s", res.code, oneLine(res.stdout+res.stderr))
	}
	return nil
}

// --------------------------------------------------------------- compare

// compareTrees requires the target tree below root to equal the source
// tree: same secret paths, same keys, same values and JSON types.
func compareTrees(t *testing.T, e *env, c *testCase, root string) error {
	want := readTree(t, &e.src, c.mount, c.kv, root)
	if len(want) == 0 {
		t.Fatalf("source tree %s/%s is empty: seeding failed", c.mount, root)
	}
	got := readTree(t, &e.dst, c.mount, c.kv, root)
	var ps problems
	for _, p := range sortedKeys(want) {
		g, ok := got[p]
		switch {
		case !ok:
			ps = append(ps, "missing in target: "+p)
		case !reflect.DeepEqual(want[p], g):
			ps = append(ps, diffSecret(p, want[p], g)...)
		}
	}
	for _, p := range sortedKeys(got) {
		if _, ok := want[p]; !ok {
			ps = append(ps, "extra in target: "+p)
		}
	}
	if c.kv == 1 {
		// Data written as kv2 into a kv1 mount lands below data/.
		if stray := readTree(t, &e.dst, c.mount, 1, "data/"+root); len(stray) > 0 {
			ps = append(ps, fmt.Sprintf("%d secrets written below %s/data/ (kv2 layout in a kv1 mount)", len(stray), c.mount))
		}
	}
	return ps.err()
}

// diffSecret reports every differing key on its own, so a known bug's
// symptoms name exactly the keys it affects and any other broken key is a
// separate problem that fails the test.
func diffSecret(p string, want, got map[string]interface{}) problems {
	var ps problems
	for _, k := range sortedKeys(want) {
		g, ok := got[k]
		switch {
		case !ok:
			ps = append(ps, fmt.Sprintf("missing key at %s: %s", p, k))
		case !reflect.DeepEqual(want[k], g):
			ps = append(ps, fmt.Sprintf("different value at %s key %s: source %s, target %s", p, k, toJSON(want[k]), toJSON(g)))
		}
	}
	for _, k := range sortedKeys(got) {
		if _, ok := want[k]; !ok {
			ps = append(ps, fmt.Sprintf("extra key at %s: %s", p, k))
		}
	}
	return ps
}

// readTree returns every readable secret below root, keyed by its path
// relative to root. Secrets whose latest version is deleted are left out.
func readTree(t *testing.T, s *server, mount string, kv int, root string) map[string]map[string]interface{} {
	t.Helper()
	tree := map[string]map[string]interface{}{}
	var walk func(rel string)
	walk = func(rel string) {
		listPath := mount + "/" + joinPath(root, rel)
		if kv == 2 {
			listPath = mount + "/metadata/" + joinPath(root, rel)
		}
		sec, err := s.client.Logical().List(listPath)
		if err != nil {
			t.Fatalf("list %s on %s: %v", listPath, s.name, err)
		}
		if sec == nil {
			return
		}
		keys, _ := sec.Data["keys"].([]interface{})
		for _, k := range keys {
			name, _ := k.(string)
			child := joinPath(rel, strings.TrimSuffix(name, "/"))
			if strings.HasSuffix(name, "/") {
				walk(child)
				continue
			}
			if data, ok := readKV(t, s, mount, kv, joinPath(root, child)); ok {
				tree[child] = data
			}
		}
	}
	walk("")
	return tree
}

// readKV reads one secret. ok is false if it does not exist or its latest
// version is deleted.
func readKV(t *testing.T, s *server, mount string, kv int, path string) (map[string]interface{}, bool) {
	t.Helper()
	full := mount + "/" + path
	if kv == 2 {
		full = mount + "/data/" + path
	}
	sec, err := s.client.Logical().Read(full)
	if err != nil {
		var respErr *api.ResponseError
		if errors.As(err, &respErr) && respErr.StatusCode == 404 {
			return nil, false
		}
		t.Fatalf("read %s on %s: %v", full, s.name, err)
	}
	if sec == nil || sec.Data == nil {
		return nil, false
	}
	if kv == 1 {
		return sec.Data, true
	}
	data, ok := sec.Data["data"].(map[string]interface{})
	if !ok {
		return nil, false
	}
	return data, true
}

// readMetadata returns the kv2 metadata fields that a migration should keep.
func readMetadata(t *testing.T, s *server, mount, path string) map[string]interface{} {
	t.Helper()
	sec, err := s.client.Logical().Read(mount + "/metadata/" + path)
	if err != nil || sec == nil {
		t.Fatalf("read metadata %s on %s: %v", path, s.name, err)
	}
	m := map[string]interface{}{}
	for _, k := range []string{"custom_metadata", "max_versions", "cas_required", "delete_version_after"} {
		m[k] = sec.Data[k]
	}
	return m
}

// --------------------------------------------------------------- setup

func loadEnv(t *testing.T) *env {
	t.Helper()
	get := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			// Not a skip: this test only builds with -tags migration, so a
			// missing variable is a broken setup, not an opt-out.
			t.Fatalf("%s is not set; run test/migration/run.sh", k)
		}
		return v
	}
	e := &env{
		bin: get("MEDUSA_BIN"),
		src: server{name: "source", addr: get("MIG_SRC_ADDR"), token: get("MIG_SRC_TOKEN"), caCert: os.Getenv("MIG_SRC_CACERT")},
		dst: server{name: "target", addr: get("MIG_DST_ADDR"), token: get("MIG_DST_TOKEN"), caCert: os.Getenv("MIG_DST_CACERT")},
		// Optional, like the CA certificates.
		insecureHTTP: os.Getenv("MIG_ALLOW_INSECURE_HTTP") == "1",
	}
	bin, err := filepath.Abs(e.bin)
	if err != nil {
		t.Fatal(err)
	}
	e.bin = bin
	for _, s := range []*server{&e.src, &e.dst} {
		cfg := api.DefaultConfig()
		cfg.Address = s.addr
		if s.caCert != "" {
			ca, err := filepath.Abs(s.caCert)
			if err != nil {
				t.Fatal(err)
			}
			s.caCert = ca
			if err := cfg.ConfigureTLS(&api.TLSConfig{CACert: ca}); err != nil {
				t.Fatalf("CA certificate for %s: %v", s.name, err)
			}
		}
		c, err := api.NewClient(cfg)
		if err != nil {
			t.Fatalf("client for %s: %v", s.name, err)
		}
		c.SetToken(s.token)
		health, err := c.Sys().Health()
		if err != nil {
			t.Fatalf("%s at %s is not reachable: %v", s.name, s.addr, err)
		}
		t.Logf("%s: version %s", s.name, health.Version)
		s.client = c
	}
	return e
}

func enableMount(t *testing.T, s *server, path string, version int) {
	t.Helper()
	mounts, err := s.client.Sys().ListMounts()
	if err != nil {
		t.Fatalf("list mounts on %s: %v", s.name, err)
	}
	if m, ok := mounts[path+"/"]; ok {
		if m.Options["version"] != fmt.Sprint(version) && !(version == 1 && m.Options["version"] == "") {
			t.Fatalf("%s: mount %s exists with kv version %q, want %d", s.name, path, m.Options["version"], version)
		}
		return
	}
	err = s.client.Sys().Mount(path, &api.MountInput{Type: "kv", Options: map[string]string{"version": fmt.Sprint(version)}})
	if err != nil {
		t.Fatalf("enable %s on %s: %v", path, s.name, err)
	}
}

// seedSecrets writes secrets (relative path to JSON object) below root on
// the source, in the case's mount.
func seedSecrets(secrets map[string]string) func(*testing.T, *env, *testCase, string) {
	return func(t *testing.T, e *env, c *testCase, root string) {
		t.Helper()
		for _, p := range sortedKeys(secrets) {
			writeKV(t, &e.src, c.mount, c.kv, root+"/"+p, secrets[p])
		}
	}
}

// writeKV writes a secret and remembers its values, so that any medusa run
// of the case that prints one fails (see checkLeaks).
func writeKV(t *testing.T, s *server, mount string, kv int, path, data string) {
	t.Helper()
	rememberSecret(t, data)
	if kv == 2 {
		writeRaw(t, s, mount+"/data/"+path, `{"data":`+data+`}`)
		return
	}
	writeRaw(t, s, mount+"/"+path, data)
}

// writeRaw writes a JSON body as is, so values such as big integers reach
// the server exactly as written.
func writeRaw(t *testing.T, s *server, path, body string) {
	t.Helper()
	if _, err := s.client.Logical().WriteBytes(path, []byte(body)); err != nil {
		t.Fatalf("write %s on %s: %v", path, s.name, err)
	}
}

// --------------------------------------------------------------- helpers

func openssl(t *testing.T, args ...string) {
	t.Helper()
	out, err := exec.Command("openssl", args...).CombinedOutput() // #nosec G204 -- fixed test arguments
	if err != nil {
		t.Fatalf("openssl %v: %v\n%s", args, err, out)
	}
}

func mustJSON(t *testing.T, s string) map[string]interface{} {
	t.Helper()
	d := json.NewDecoder(strings.NewReader(s))
	d.UseNumber()
	var m map[string]interface{}
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func toJSON(v interface{}) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(b)
}

func randomHex(t *testing.T, n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func joinPath(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "/" + b
}

// oneLine joins all of the output on one line, so a reason printed below a
// summary line still reaches the report and the symptom match.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
