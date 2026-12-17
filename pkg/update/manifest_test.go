package update

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validManifest() *Manifest {
	return &Manifest{
		Schema:  1,
		Version: "v-test",
		Commit:  "0123456789abcdef0123456789abcdef01234567",
		Assets: map[string]Asset{
			"linux/amd64": {URL: "gate_linux_amd64", Size: 10, Sha256: strings.Repeat("a", 64)},
		},
	}
}

func TestManifestValidate(t *testing.T) {
	if err := validManifest().Validate(); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	mutations := map[string]func(m *Manifest){
		"schema":    func(m *Manifest) { m.Schema = 2 },
		"commit":    func(m *Manifest) { m.Commit = "not-a-commit" },
		"no assets": func(m *Manifest) { m.Assets = nil },
		"no url":    func(m *Manifest) { a := m.Assets["linux/amd64"]; a.URL = ""; m.Assets["linux/amd64"] = a },
		"size":      func(m *Manifest) { a := m.Assets["linux/amd64"]; a.Size = 0; m.Assets["linux/amd64"] = a },
		"sha256":    func(m *Manifest) { a := m.Assets["linux/amd64"]; a.Sha256 = "zz"; m.Assets["linux/amd64"] = a },
	}
	for name, mutate := range mutations {
		m := validManifest()
		mutate(m)
		if err := m.Validate(); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestSameCommit(t *testing.T) {
	full := "0123456789abcdef0123456789abcdef01234567"
	cases := []struct {
		a, b string
		want bool
	}{
		{full, full, true},
		{full, full[:7], true},
		{strings.ToUpper(full[:10]), full, true},
		{" unknown ", full, false},
		{"", full, false},
		{"unknown", "unknown", false},
		{full, strings.Repeat("f", 40), false},
	}
	for _, tc := range cases {
		if got := SameCommit(tc.a, tc.b); got != tc.want {
			t.Errorf("SameCommit(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestApplyProxy(t *testing.T) {
	const raw = "https://github.com/o/r/releases/download/latest/manifest.json"
	if got := applyProxy("", raw); got != raw {
		t.Errorf("empty proxy changed the URL: %q", got)
	}
	if got, want := applyProxy("https://gh-proxy.com/", raw), "https://gh-proxy.com/"+raw; got != want {
		t.Errorf("applyProxy = %q, want %q", got, want)
	}
	if got, want := applyProxy("https://gh-proxy.com", raw), "https://gh-proxy.com/"+raw; got != want {
		t.Errorf("applyProxy without trailing slash = %q, want %q", got, want)
	}
	proxied := "https://gh-proxy.com/" + raw
	if got := applyProxy("https://gh-proxy.com/", proxied); got != proxied {
		t.Errorf("applyProxy doubled the prefix: %q", got)
	}
}

func TestLocationJoin(t *testing.T) {
	remote, err := parseLocation("https://example.com/download/latest/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	joined, err := remote.join("gate_linux_amd64")
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://example.com/download/latest/gate_linux_amd64"; joined.path != want {
		t.Errorf("join = %q, want %q", joined.path, want)
	}

	dir := t.TempDir()
	local, err := parseLocation(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	joined, err = local.join("gate_linux_amd64")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "gate_linux_amd64"); joined.path != want {
		t.Errorf("join = %q, want %q", joined.path, want)
	}
}

func TestFetchManifestLocalFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.json")
	data, err := json.Marshal(validManifest())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	m, loc, err := fetchManifest(context.Background(), Config{ManifestURL: path})
	if err != nil {
		t.Fatal(err)
	}
	if m.Commit != validManifest().Commit {
		t.Errorf("commit = %q", m.Commit)
	}
	asset, err := loc.join("gate_linux_amd64")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "gate_linux_amd64"); asset.path != want {
		t.Errorf("asset = %q, want %q", asset.path, want)
	}
}

func TestFetchManifestThroughProxy(t *testing.T) {
	data, err := json.Marshal(validManifest())
	if err != nil {
		t.Fatal(err)
	}
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	manifestURL := srv.URL + "/manifest.json"
	proxy := srv.URL + "/proxy/"
	if _, _, err := fetchManifest(context.Background(), Config{ManifestURL: manifestURL, Proxy: proxy}); err != nil {
		t.Fatal(err)
	}
	if want := "/proxy/" + manifestURL; gotPath != want {
		t.Errorf("requested %q, want %q", gotPath, want)
	}
}

func TestFetchManifestRejectsPlainHTTP(t *testing.T) {
	_, _, err := fetchManifest(context.Background(), Config{ManifestURL: "http://example.com/manifest.json"})
	if err == nil {
		t.Fatal("expected plain HTTP to be refused")
	}
}
