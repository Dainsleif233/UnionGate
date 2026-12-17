package update

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.minekube.com/gate/pkg/version"
)

const (
	manifestSchema   = 1
	maxManifestBytes = 1 << 20
	maxAssetBytes    = 512 << 20
)

// Manifest is the build information published next to the executables.
// Asset keys are "GOOS/GOARCH" and asset URLs are resolved relative to the
// manifest location.
type Manifest struct {
	Schema  int              `json:"schema"`
	Version string           `json:"version,omitempty"`
	Commit  string           `json:"commit"`
	BuiltAt string           `json:"builtAt,omitempty"`
	Assets  map[string]Asset `json:"assets"`
}

// Asset is one downloadable executable.
type Asset struct {
	URL    string `json:"url"`
	Size   int64  `json:"size"`
	Sha256 string `json:"sha256"`
}

// Validate reports a manifest this Gate cannot use.
func (m *Manifest) Validate() error {
	if m.Schema != manifestSchema {
		return fmt.Errorf("unsupported manifest schema %d (this Gate understands %d)", m.Schema, manifestSchema)
	}
	if !validCommit(m.Commit) {
		return fmt.Errorf("manifest commit %q is not a git commit hash", m.Commit)
	}
	if len(m.Assets) == 0 {
		return fmt.Errorf("manifest lists no assets")
	}
	for platform, a := range m.Assets {
		switch {
		case a.URL == "":
			return fmt.Errorf("manifest asset %q has no url", platform)
		case a.Size <= 0 || a.Size > maxAssetBytes:
			return fmt.Errorf("manifest asset %q has an unusable size %d", platform, a.Size)
		case !validSHA256(a.Sha256):
			return fmt.Errorf("manifest asset %q has an invalid sha256 %q", platform, a.Sha256)
		}
	}
	return nil
}

func validCommit(s string) bool {
	if len(s) < 7 || len(s) > 64 {
		return false
	}
	for _, r := range strings.ToLower(s) {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return true
}

func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// SameCommit reports whether two commit ids name the same commit. Short and
// full hashes of one commit compare equal; empty or unknown values never do.
func SameCommit(a, b string) bool {
	a, b = normalizeCommit(a), normalizeCommit(b)
	if a == "" || b == "" {
		return false
	}
	short, long := a, b
	if len(short) > len(long) {
		short, long = long, short
	}
	return len(short) >= 7 && strings.HasPrefix(long, short)
}

func normalizeCommit(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "unknown" {
		return ""
	}
	return s
}

// location is where a manifest or an asset is read from: an HTTP(S) URL or
// a local file path.
type location struct {
	remote bool
	path   string // the URL when remote, the file path otherwise
}

// parseLocation accepts an HTTP(S) URL, a file URL or a plain file path.
func parseLocation(raw string) (location, error) {
	if raw == "" {
		return location{}, fmt.Errorf("empty location")
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return location{}, err
		}
		switch u.Scheme {
		case "http", "https":
			return location{remote: true, path: raw}, nil
		case "file":
			return location{path: filepath.FromSlash(u.Path)}, nil
		default:
			return location{}, fmt.Errorf("unsupported URL scheme %q", u.Scheme)
		}
	}
	return location{path: raw}, nil
}

// join resolves rel against the location. Remote locations resolve it as
// a relative URL, local ones as a sibling file.
func (l location) join(rel string) (location, error) {
	if !l.remote {
		if filepath.IsAbs(rel) {
			return parseLocation(rel)
		}
		return location{path: filepath.Join(filepath.Dir(l.path), filepath.FromSlash(rel))}, nil
	}
	base, err := url.Parse(l.path)
	if err != nil {
		return location{}, err
	}
	ref, err := url.Parse(rel)
	if err != nil {
		return location{}, err
	}
	return location{remote: true, path: base.ResolveReference(ref).String()}, nil
}

// open starts reading the location, prepending the proxy to remote URLs.
func (l location) open(ctx context.Context, proxy string) (io.ReadCloser, error) {
	if !l.remote {
		return os.Open(l.path)
	}
	target := applyProxy(proxy, l.path)
	u, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("refusing plain HTTP for %s: use https or a loopback address", u.Host)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", version.UserAgent())
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", target, resp.Status)
	}
	return resp.Body, nil
}

func applyProxy(proxy, raw string) string {
	proxy = strings.TrimSpace(proxy)
	if proxy == "" || strings.HasPrefix(raw, proxy) {
		return raw
	}
	return strings.TrimRight(proxy, "/") + "/" + raw
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// httpClient has no overall timeout: each operation bounds itself with a
// context deadline.
var httpClient = &http.Client{}

// fetchManifest reads and validates the manifest of cfg.
func fetchManifest(ctx context.Context, cfg Config) (*Manifest, location, error) {
	loc, err := parseLocation(cfg.ManifestURL)
	if err != nil {
		return nil, location{}, fmt.Errorf("update.manifestUrl: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	body, err := loc.open(ctx, cfg.Proxy)
	if err != nil {
		return nil, location{}, fmt.Errorf("cannot read the build manifest: %w", err)
	}
	defer func() { _ = body.Close() }()
	data, err := io.ReadAll(io.LimitReader(body, maxManifestBytes+1))
	if err != nil {
		return nil, location{}, fmt.Errorf("cannot read the build manifest: %w", err)
	}
	if len(data) > maxManifestBytes {
		return nil, location{}, fmt.Errorf("the build manifest is larger than %d bytes", maxManifestBytes)
	}
	m := &Manifest{}
	if err := json.Unmarshal(data, m); err != nil {
		return nil, location{}, fmt.Errorf("cannot parse the build manifest: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, location{}, fmt.Errorf("invalid build manifest: %w", err)
	}
	return m, loc, nil
}
