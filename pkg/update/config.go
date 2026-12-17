package update

import "fmt"

// Config configures Gate's self-update.
type Config struct {
	// Enabled runs the scheduled check while Gate is running. It is off by
	// default; the `gate update` command works either way.
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// ManifestURL is the build manifest to compare against, as an HTTP(S)
	// URL or a local file path.
	ManifestURL string `json:"manifestUrl,omitempty" yaml:"manifestUrl,omitempty"`
	// Proxy is prepended to HTTP(S) URLs (the manifest and the assets),
	// e.g. "https://gh-proxy.com/". Empty means direct access.
	Proxy string `json:"proxy,omitempty" yaml:"proxy,omitempty"`
	// Schedule is the crontab expression of the check in local time,
	// e.g. "0 4 * * *" for 04:00 every day.
	Schedule string `json:"schedule,omitempty" yaml:"schedule,omitempty"`
}

// DefaultConfig is the default self-update configuration.
var DefaultConfig = Config{
	Enabled:     false,
	ManifestURL: "https://github.com/Dainsleif233/UnionGate/releases/download/latest/manifest.json",
	Proxy:       "https://gh-proxy.com/",
	Schedule:    "0 4 * * *",
}

// Validate reports a malformed schedule expression at startup instead of
// silently never running the check.
func (c Config) Validate() error {
	if _, err := ParseSchedule(c.Schedule); err != nil {
		return fmt.Errorf("update.schedule: %w", err)
	}
	if c.Enabled && c.ManifestURL == "" {
		return fmt.Errorf("update.manifestUrl must be set when update.enabled is true")
	}
	return nil
}
