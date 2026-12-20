package release_test

import (
	"archive/zip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"bimeron/internal/releasecard"
	"bimeron/release"
)

func writeManifestArchives(t *testing.T, dir, tag string) map[string][]byte {
	t.Helper()
	executables := make(map[string][]byte)
	for _, arch := range []string{"amd64", "arm64"} {
		binary := filepath.Join(dir, "core-"+arch+".exe")
		build := exec.Command("go", "build", "-trimpath", "-tags", release.WindowsUpdateContractTag, "-o", binary, "../cmd/bimeron")
		build.Env = append(os.Environ(), "GOOS=windows", "GOARCH="+arch, "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build Windows contract fixture: %v: %s", err, out)
		}
		exe, err := os.ReadFile(binary)
		if err != nil {
			t.Fatal(err)
		}
		executables[arch] = exe
		writeManifestArchive(t, filepath.Join(dir, "bimeron-"+tag+"-windows-"+arch+".zip"), "windows-"+arch+"/bimeron.exe", exe)
		writeManifestArchive(t, filepath.Join(dir, "bimeron-"+tag+"-linux-"+arch+".zip"), "fixture", []byte(arch))
	}
	return executables
}

func TestManifestGenerationAndTamper(t *testing.T) {
	isolateSignerEnv(t)
	dir := t.TempDir()
	executables := writeManifestArchives(t, dir, "v0.5.1-beta.2")
	seed := make([]byte, ed25519.SeedSize)
	key := ed25519.NewKeyFromSeed(seed)
	run := func(verify bool) error {
		args := []string{"run", "../scripts/release-manifest.go", "-tag", "v0.5.1-beta.2", "-dir", dir, "-compat", "compatibility.json"}
		if verify {
			args = append(args, "-verify")
		}
		cmd := exec.Command("go", args...)
		cmd.Env = append(os.Environ(), "BIMERON_RELEASE_ED25519_KEY="+base64.StdEncoding.EncodeToString(key))
		cmd.Env = append(cmd.Env, "BIMERON_RELEASE_ED25519_PUBLIC_KEY="+base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
		out, err := cmd.CombinedOutput()
		if err != nil {
			return &commandError{err, string(out)}
		}
		return nil
	}
	if err := run(false); err != nil {
		t.Fatal(err)
	}
	if err := run(true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "update-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"channel": "beta"`) || !strings.Contains(string(data), `"size":`) || !strings.Contains(string(data), `"gui_min": "0.3.1"`) || !strings.Contains(string(data), `"gui_max_exclusive": "0.5.1-0"`) || !strings.Contains(string(data), `"gui_reviewed": true`) {
		t.Fatal(string(data))
	}
	var manifest struct {
		Archives []struct {
			OS               string `json:"os"`
			Arch             string `json:"arch"`
			UpdateContract   int    `json:"kill_switch_update_hold_contract"`
			ExecutableSHA256 string `json:"executable_sha256"`
		} `json:"archives"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	for _, artifact := range manifest.Archives {
		if artifact.OS == "windows" {
			want := fmt.Sprintf("%x", sha256.Sum256(executables[artifact.Arch]))
			if artifact.UpdateContract != 1 || artifact.ExecutableSHA256 != want {
				t.Fatal("contract not bound to the Windows executable", artifact)
			}
		} else if artifact.UpdateContract != 0 || artifact.ExecutableSHA256 != "" {
			t.Fatal("unexpected contract for unsupported artifact", artifact)
		}
	}
	amd64ZIP := filepath.Join(dir, "bimeron-v0.5.1-beta.2-windows-amd64.zip")
	bare := filepath.Join(dir, "untagged.exe")
	build := exec.Command("go", "build", "-trimpath", "-o", bare, "../cmd/bimeron")
	build.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build untagged fixture: %v: %s", err, out)
	}
	untagged, err := os.ReadFile(bare)
	if err != nil {
		t.Fatal(err)
	}
	wrongPE := append([]byte(nil), executables["amd64"]...)
	peOffset := binary.LittleEndian.Uint32(wrongPE[0x3c:])
	binary.LittleEndian.PutUint16(wrongPE[peOffset+4:], 0xaa64)
	for _, tc := range []struct {
		name, member string
		image        []byte
	}{
		{"missing canonical member", "BIMERON.EXE", executables["amd64"]},
		{"wrong PE machine", "windows-amd64/bimeron.exe", wrongPE},
		{"wrong architecture", "windows-amd64/bimeron.exe", executables["arm64"]},
		{"untagged", "windows-amd64/bimeron.exe", untagged},
		{"malformed image", "windows-amd64/bimeron.exe", []byte("invalid")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeManifestArchive(t, amd64ZIP, tc.member, tc.image)
			if err := run(false); err == nil || !strings.Contains(err.Error(), "Windows") {
				t.Fatalf("expected Windows contract refusal, got %v", err)
			}
		})
	}
	for _, secondMember := range []string{"windows-amd64/bimeron.exe", "windows-amd64/BIMERON.EXE"} {
		writeManifestArchive(t, amd64ZIP, "windows-amd64/bimeron.exe", executables["amd64"], secondMember)
		if err := run(false); err == nil || !strings.Contains(err.Error(), "Windows") {
			t.Fatalf("expected duplicate or ambiguous Windows contract refusal, got %v", err)
		}
	}
	writeManifestArchive(t, amd64ZIP, "windows-amd64/bimeron.exe", executables["amd64"])
	signature, err := os.ReadFile(filepath.Join(dir, "update-manifest.json.sig"))
	if err != nil {
		t.Fatal(err)
	}
	if err := run(false); err != nil {
		t.Fatal(err)
	}
	repeated, err := os.ReadFile(filepath.Join(dir, "update-manifest.json"))
	if err != nil || string(repeated) != string(data) {
		t.Fatal("manifest is not deterministic", err)
	}
	repeatedSignature, err := os.ReadFile(filepath.Join(dir, "update-manifest.json.sig"))
	if err != nil || string(repeatedSignature) != string(signature) {
		t.Fatal("signature is not deterministic", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "update-manifest.json"), append(data, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(true); err == nil {
		t.Fatal("manifest tampering accepted")
	}
	if err := run(false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bimeron-v0.5.1-beta.2-linux-arm64.zip"), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(true); err == nil {
		t.Fatal("archive tampering accepted")
	}
}

func TestStableManifestRejectsWrongKeyAndMissingArchive(t *testing.T) {
	isolateSignerEnv(t)
	dir := t.TempDir()
	writeManifestArchives(t, dir, "v0.5.0")
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	args := []string{"run", "../scripts/release-manifest.go", "-tag", "v0.5.0", "-dir", dir, "-compat", "compatibility.json"}
	invoke := func(verify bool, public string) error {
		commandArgs := append([]string(nil), args...)
		if verify {
			commandArgs = append(commandArgs, "-verify")
		}
		cmd := exec.Command("go", commandArgs...)
		cmd.Env = append(os.Environ(), "BIMERON_RELEASE_ED25519_KEY="+base64.StdEncoding.EncodeToString(key), "BIMERON_RELEASE_ED25519_PUBLIC_KEY="+public)
		_, err := cmd.CombinedOutput()
		return err
	}
	pub := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	if err := invoke(false, pub); err != nil {
		t.Fatal(err)
	}
	reviewed := exec.Command("go", append(append([]string(nil), args...), "-require-reviewed")...)
	reviewed.Env = append(os.Environ(), "BIMERON_RELEASE_ED25519_KEY="+base64.StdEncoding.EncodeToString(key), "BIMERON_RELEASE_ED25519_PUBLIC_KEY="+pub)
	if output, err := reviewed.CombinedOutput(); err != nil {
		t.Fatalf("reviewed GUI compatibility rejected: %s: %v", output, err)
	}
	provisional, err := os.ReadFile("compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	provisional = []byte(strings.Replace(string(provisional), `"gui_reviewed": true`, `"gui_reviewed": false`, 1))
	provisionalPath := filepath.Join(dir, "provisional-compatibility.json")
	if err := os.WriteFile(provisionalPath, provisional, 0600); err != nil {
		t.Fatal(err)
	}
	unreviewedArgs := append(append([]string(nil), args...), "-compat", provisionalPath, "-require-reviewed")
	unreviewed := exec.Command("go", unreviewedArgs...)
	unreviewed.Env = reviewed.Env
	if err := unreviewed.Run(); err == nil {
		t.Fatal("unreviewed GUI compatibility accepted for publication")
	}
	if err := invoke(false, pub); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "update-manifest.json"))
	if err != nil || !strings.Contains(string(data), `"channel": "stable"`) {
		t.Fatal(err, string(data))
	}
	if err := invoke(true, base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))); err == nil {
		t.Fatal("wrong public key accepted")
	}
	if err := invoke(true, pub); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "bimeron-v0.5.0-linux-arm64.zip")); err != nil {
		t.Fatal(err)
	}
	if err := invoke(false, pub); err == nil {
		t.Fatal("missing archive accepted")
	}
}

type commandError struct {
	cause  error
	output string
}

func (e *commandError) Error() string { return e.cause.Error() + ": " + e.output }

// The hardware signer accepts at most releasecard.MaxManifestSize bytes; the
// publisher must refuse a larger manifest for every key type, and the current
// manifest shape must stay well below the bound.
func TestManifestSizeBound(t *testing.T) {
	isolateSignerEnv(t)
	dir := t.TempDir()
	writeManifestArchives(t, dir, "v0.12.34-beta.56")
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	sign := func(compat string) (string, error) {
		cmd := exec.Command("go", "run", "../scripts/release-manifest.go", "-tag", "v0.12.34-beta.56", "-dir", dir, "-compat", compat)
		cmd.Env = append(os.Environ(), "BIMERON_RELEASE_ED25519_KEY="+base64.StdEncoding.EncodeToString(key))
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := sign("compatibility.json"); err != nil {
		t.Fatal(err, out)
	}
	data, err := os.ReadFile(filepath.Join(dir, "update-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > releasecard.MaxManifestSize*3/4 {
		t.Fatalf("manifest is %d bytes, close to the %d-byte hardware signing bound", len(data), releasecard.MaxManifestSize)
	}
	compat, err := os.ReadFile("compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	large := strings.Replace(string(compat), `"gui_min": "0.3.1"`, `"gui_min": "0.3.0-`+strings.Repeat("x", releasecard.MaxManifestSize)+`"`, 1)
	largePath := filepath.Join(dir, "large-compatibility.json")
	if err := os.WriteFile(largePath, []byte(large), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := sign(largePath); err == nil || !strings.Contains(out, "at most 2560 bytes") {
		t.Fatalf("oversized manifest was not refused: %v %s", err, out)
	}
}

// isolateSignerEnv clears signer settings inherited from the developer's
// environment and allows the fixed test key, which no verifier pins.
func isolateSignerEnv(t *testing.T) {
	t.Helper()
	t.Setenv("BIMERON_RELEASE_CARD_SERIAL", "")
	t.Setenv("BIMERON_RELEASE_ED25519_KEY", "")
	t.Setenv("BIMERON_RELEASE_ED25519_PUBLIC_KEY", "")
	t.Setenv("BIMERON_RELEASE_TEST_UNPINNED_KEY", "1")
}

// Every key is limited to its release range, so a release that Core repair
// (hardware keys only) would reject cannot be published. These checks run
// before any card, signature or archive is touched.
func TestManifestKeyPolicy(t *testing.T) {
	isolateSignerEnv(t)
	dir := t.TempDir()
	belowFloor := filepath.Join(dir, "below-floor.json")
	const fixture = `{"schema":1,"ipc_min":1,"ipc_max":1,"gui_min":"0.3.0","gui_max_exclusive":"0.3.3","gui_reviewed":true,"profile_format":1}`
	if err := os.WriteFile(belowFloor, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(tag, compatPath string, env ...string) string {
		t.Helper()
		args := []string{"run", "../scripts/release-manifest.go", "-tag", tag, "-dir", dir, "-compat", compatPath}
		// Card signing is checked without -verify; the policy refuses before any card is opened.
		if !strings.Contains(strings.Join(env, " "), "BIMERON_RELEASE_CARD_SERIAL=2") {
			args = append(args, "-verify")
		}
		cmd := exec.Command("go", args...)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("%s accepted with %v", tag, env)
		}
		return string(out)
	}
	legacy := "BIMERON_RELEASE_ED25519_PUBLIC_KEY=" + release.LegacyReleaseKey
	hardware := "BIMERON_RELEASE_ED25519_PUBLIC_KEY=" + release.HardwareReleaseKeys[0]
	card := "BIMERON_RELEASE_CARD_SERIAL=22337246"
	for _, tc := range []struct {
		name, tag, compat, want string
		env                     []string
	}{
		{"legacy key after beta.2", "v0.4.0-beta.3", "compatibility.json", "is retired", []string{legacy}},
		{"legacy key on a card", "v0.4.0", "compatibility.json", "is retired", []string{legacy, card}},
		{"legacy key signing a legacy tag", "v0.4.0-beta.2", "compatibility.json", "signs nothing new", []string{legacy, card}},
		{"hardware key on a legacy tag", "v0.4.0-beta.2", "compatibility.json", "only releases after v0.4.0-beta.2", []string{hardware}},
		{"hardware gui_min below 0.3.1", "v0.4.0-beta.3", belowFloor, "gui_min must be at least 0.3.1", []string{hardware}},
		{"unpinned key outside tests", "v0.4.0-beta.3", "compatibility.json", "not a release signing key", []string{"BIMERON_RELEASE_ED25519_PUBLIC_KEY=" + base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize)), "BIMERON_RELEASE_TEST_UNPINNED_KEY="}},
	} {
		if out := run(tc.tag, tc.compat, tc.env...); !strings.Contains(out, tc.want) {
			t.Fatalf("%s: got %q, want %q", tc.name, out, tc.want)
		}
	}
	// With an allowed key and gui_min the policy passes and verification
	// proceeds to the (absent) archives.
	if out := run("v0.4.0-beta.3", "compatibility.json", hardware); strings.Contains(out, "gui_min") || strings.Contains(out, "signing key") || strings.Contains(out, "retired") || strings.Contains(out, "only releases after") {
		t.Fatalf("allowed hardware key refused by policy: %s", out)
	}
	if out := run("v0.4.0-beta.2", "compatibility.json", legacy); strings.Contains(out, "retired") || strings.Contains(out, "signing key") {
		t.Fatalf("legacy key refused for a legacy tag: %s", out)
	}
}

// The publisher refuses the test-only key escape hatch and GOFLAGS before
// doing anything else.
func TestReleaseScriptsRefuseTestKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("release scripts run under bash on the release host")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	config := filepath.Join(t.TempDir(), "goenv")
	if err := os.WriteFile(config, []byte("GOFLAGS=-n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ env, want string }{
		{"BIMERON_RELEASE_TEST_UNPINNED_KEY=1", "unset BIMERON_RELEASE_TEST_UNPINNED_KEY"},
		{"GOFLAGS=-tags=extra", "unset GOFLAGS"},
		{"GOENV=" + config, "unset GOFLAGS"},
		{"GOEXPERIMENT=arenas", "unset GOFLAGS and GOEXPERIMENT"},
	} {
		cmd := exec.Command(bash, "../scripts/publish-prepared-release.sh", "v0.5.0", t.TempDir())
		cmd.Env = append(os.Environ(), "BIMERON_RELEASE_TEST_UNPINNED_KEY=", "GOENV=off", "GOFLAGS=", "GOEXPERIMENT=", tc.env)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), tc.want) {
			t.Fatalf("publisher ran with %s: %v %s", tc.env, err, out)
		}
	}
}

func TestDesktopPublisherRejectsWrongInventory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("publisher runs on the bash release host")
	}
	dir := t.TempDir()
	add := func(name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	reject := func(tag, want string) {
		t.Helper()
		cmd := exec.Command("bash", "../scripts/publish-prepared-release.sh", tag, dir)
		cmd.Env = append(os.Environ(), "BIMERON_RELEASE_ED25519_PUBLIC_KEY="+release.HardwareReleaseKeys[0])
		if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), want) {
			t.Fatalf("want %q, got %v: %s", want, err, out)
		}
	}
	for _, name := range []string{"SHA256SUMS", "update-manifest.json", "update-manifest.json.sig"} {
		add(name)
	}
	for _, target := range []string{"linux-amd64", "linux-arm64", "windows-amd64"} {
		add("bimeron-v0.6.0-" + target + ".zip")
	}
	reject("v0.6.0", "missing release asset: bimeron-v0.6.0-windows-arm64.zip")
	add("bimeron-v0.6.0-windows-arm64.zip")
	add("bimeron-v0.6.0-macos-arm64.zip")
	reject("v0.6.0", "unexpected files")
	reject("v0.6.1", "missing release asset: bimeron-v0.6.1-android.zip")
}

func writeManifestArchive(t *testing.T, path, name string, content []byte, extraNames ...string) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	archive := zip.NewWriter(file)
	for _, member := range append([]string{name}, extraNames...) {
		entry, err := archive.Create(member)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
}
