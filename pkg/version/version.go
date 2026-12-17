package version

import (
	"net/http"
	"strings"
)

// Version information set by build flags
// Version is the current version of Gate.
// Set using -ldflags "-X go.minekube.com/gate/pkg/version.Version=v1.2.3"
var Version string = "unknown"

// Commit is the git commit the binary was built from.
// Set using -ldflags "-X go.minekube.com/gate/pkg/version.Commit=<sha>".
// It is what the self-update compares a build manifest against; "unknown"
// means the build cannot be matched to a manifest entry.
var Commit string = "unknown"

func String() string {
	return Version
}

func UserAgent() string {
	s := strings.Builder{}
	s.WriteString("Minekube-Gate/")
	if v := String(); v != "" {
		s.WriteString(v)
	} else {
		s.WriteString("Dirty")
	}
	return s.String()
}

func UserAgentHeader() http.Header {
	h := make(http.Header)
	h.Set("User-Agent", UserAgent())
	return h
}
