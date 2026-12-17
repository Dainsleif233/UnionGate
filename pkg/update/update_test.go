package update

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/go-logr/logr"

	"go.minekube.com/gate/pkg/version"
)

func TestCheck(t *testing.T) {
	m := &Manifest{
		Schema:  1,
		Version: "v-test",
		Commit:  "0123456789abcdef0123456789abcdef01234567",
		Assets: map[string]Asset{
			runtime.GOOS + "/" + runtime.GOARCH: {URL: "asset", Size: 1, Sha256: strings.Repeat("a", 64)},
		},
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	old := version.Commit
	t.Cleanup(func() { version.Commit = old })

	u := New(Config{ManifestURL: srv.URL + "/manifest.json"}, logr.Discard(), nil)
	ctx := context.Background()

	version.Commit = m.Commit[:7] // a short hash is the same commit
	res, err := u.Check(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Available {
		t.Error("the same commit must not be an update")
	}
	if res.RemoteCommit != m.Commit {
		t.Errorf("remote commit = %q", res.RemoteCommit)
	}

	version.Commit = strings.Repeat("f", 40)
	res, err = u.Check(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Available {
		t.Error("a different commit must be an update")
	}

	version.Commit = "unknown"
	if _, err := u.Check(ctx); err == nil {
		t.Error("an unknown local commit must fail")
	}
}
