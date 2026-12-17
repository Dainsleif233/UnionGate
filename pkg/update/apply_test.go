package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDownloadVerifies(t *testing.T) {
	payload := []byte("some executable bytes")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	loc, err := parseLocation(srv.URL + "/asset")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	asset := Asset{URL: "asset", Size: int64(len(payload)), Sha256: hex.EncodeToString(sum[:])}

	dst := filepath.Join(t.TempDir(), "out")
	if err := download(context.Background(), loc, "", dst, asset); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Errorf("downloaded %q", got)
	}

	badHash := asset
	badHash.Sha256 = strings.Repeat("0", 64)
	if err := download(context.Background(), loc, "", filepath.Join(t.TempDir(), "bad"), badHash); err == nil {
		t.Error("expected a sha256 mismatch")
	}
	badSize := asset
	badSize.Size++
	if err := download(context.Background(), loc, "", filepath.Join(t.TempDir(), "bad"), badSize); err == nil {
		t.Error("expected a size mismatch")
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		t.Fatal(err)
	}
}

func exeName() string {
	if runtime.GOOS == "windows" {
		return "gate.exe"
	}
	return "gate"
}

func TestReplaceExecutable(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), exeName())
	copyFile(t, self, target)

	staged := stagedPath(target)
	if err := os.WriteFile(staged, []byte("replacement"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := replaceExecutable(staged, target); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "replacement" {
		t.Errorf("target content = %q", got)
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Errorf("staged file still exists: %v", err)
	}
}

// TestProbeHelper is the smoke-test child process of TestApplyUpdate.
func TestProbeHelper(t *testing.T) {
	if os.Getenv("GATE_UPDATE_PROBE") != "1" {
		t.Skip("helper process for TestApplyUpdate")
	}
}

func TestApplyUpdate(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	assetBytes, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(assetBytes)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/gate_asset" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(assetBytes)
	}))
	defer srv.Close()

	oldProbe := probeArgs
	probeArgs = []string{"-test.run=TestProbeHelper"}
	t.Cleanup(func() { probeArgs = oldProbe })
	t.Setenv("GATE_UPDATE_PROBE", "1")

	loc, err := parseLocation(srv.URL + "/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	asset := Asset{URL: "gate_asset", Size: int64(len(assetBytes)), Sha256: hex.EncodeToString(sum[:])}

	exe := filepath.Join(t.TempDir(), exeName())
	copyFile(t, self, exe)
	if err := applyUpdate(context.Background(), exe, loc, "", asset); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if gotSum := sha256.Sum256(got); gotSum != sum {
		t.Error("the executable was not replaced with the verified asset")
	}

	// A bad checksum must leave the working executable untouched.
	before, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	bad := asset
	bad.Sha256 = strings.Repeat("0", 64)
	if err := applyUpdate(context.Background(), exe, loc, "", bad); err == nil {
		t.Error("expected the update to fail")
	}
	after, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Error("a failed update changed the executable")
	}
}
