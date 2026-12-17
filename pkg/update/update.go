package update

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"

	"go.minekube.com/gate/pkg/version"
)

// RestartExitCode is the exit code Gate uses after replacing its own
// executable, so a supervisor that restarts on failure brings up the new build.
const RestartExitCode = 75

// probeArgs prove that a staged executable runs on this machine before it
// replaces a working one. A variable so tests can use their own binary.
var probeArgs = []string{"-V"}

// Updater checks a build manifest and replaces the running executable.
type Updater struct {
	cfg    Config
	log    logr.Logger
	cancel context.CancelFunc

	mu      sync.Mutex
	applied bool
}

// New returns an Updater. cancel, if not nil, is called after the executable
// was replaced so the running Gate shuts down for a restart.
func New(cfg Config, log logr.Logger, cancel context.CancelFunc) *Updater {
	return &Updater{cfg: cfg, log: log, cancel: cancel}
}

// Result describes one update check.
type Result struct {
	CurrentCommit string
	RemoteCommit  string
	Version       string
	// Available reports that the manifest names a different commit and a
	// build for this platform.
	Available bool
	// Updated reports that the executable was replaced.
	Updated bool
}

type checkOutcome struct {
	Result
	asset      Asset
	loc        location
	needsApply bool
}

// Check reports whether an update is available without downloading anything.
func (u *Updater) Check(ctx context.Context) (Result, error) {
	out, err := u.check(ctx)
	return out.Result, err
}

// CheckAndApply replaces the running executable when the manifest names a
// different commit. It leaves a working executable untouched on any failure.
func (u *Updater) CheckAndApply(ctx context.Context) (Result, error) {
	out, err := u.check(ctx)
	if err != nil || !out.needsApply {
		return out.Result, err
	}
	exe, err := executablePath()
	if err != nil {
		return out.Result, err
	}
	if err := applyUpdate(ctx, exe, out.loc, u.cfg.Proxy, out.asset); err != nil {
		return out.Result, err
	}
	out.Updated = true
	u.mu.Lock()
	u.applied = true
	u.mu.Unlock()
	return out.Result, nil
}

// Applied reports that this Updater replaced the executable.
func (u *Updater) Applied() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.applied
}

func (u *Updater) check(ctx context.Context) (checkOutcome, error) {
	out := checkOutcome{Result: Result{CurrentCommit: version.Commit}}
	m, loc, err := fetchManifest(ctx, u.cfg)
	if err != nil {
		return out, err
	}
	out.RemoteCommit = m.Commit
	out.Version = m.Version
	if !validCommit(version.Commit) {
		return out, fmt.Errorf("this Gate build has no commit id (version.Commit is %q), so it cannot be compared with a manifest; build it with -X 'go.minekube.com/gate/pkg/version.Commit=<git sha>'", version.Commit)
	}
	if SameCommit(version.Commit, m.Commit) {
		return out, nil
	}
	asset, ok := m.Assets[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		return out, fmt.Errorf("the manifest has no build for %s/%s (it has: %s)", runtime.GOOS, runtime.GOARCH, platformList(m))
	}
	out.asset = asset
	out.loc = loc
	out.Available = true
	out.needsApply = true
	return out, nil
}

func platformList(m *Manifest) string {
	keys := make([]string, 0, len(m.Assets))
	for k := range m.Assets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ", ")
}

// Run checks at every occurrence of cfg.Schedule until ctx is done or an
// update was applied, in which case it cancels ctx for the restart.
func (u *Updater) Run(ctx context.Context) {
	sched, err := ParseSchedule(u.cfg.Schedule)
	if err != nil {
		u.log.Error(err, "automatic updates disabled: invalid schedule", "schedule", u.cfg.Schedule)
		return
	}
	for {
		next := sched.Next(time.Now())
		if next.IsZero() {
			u.log.Error(errors.New("the schedule never matches"), "automatic updates stopped", "schedule", u.cfg.Schedule)
			return
		}
		u.log.Info("next automatic update check", "at", next.Format(time.RFC3339), "schedule", u.cfg.Schedule)
		timer := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		res, err := u.CheckAndApply(ctx)
		switch {
		case err != nil:
			u.log.Error(err, "update check failed")
		case res.Updated:
			u.log.Info("update installed, shutting down for a restart", "version", res.Version, "commit", res.RemoteCommit)
			if u.cancel != nil {
				u.cancel()
			}
			return
		default:
			u.log.Info("Gate is up to date", "commit", res.CurrentCommit)
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// CleanupStaleExecutable removes leftovers of an earlier update next to the
// running executable. Errors are ignored: a file still locked by an old
// process is removed by the next update.
func CleanupStaleExecutable() {
	exe, err := executablePath()
	if err != nil {
		return
	}
	cleanupStale(exe)
}

func executablePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("cannot locate the running executable: %w", err)
	}
	// Replacing a symlink would replace the link, not the binary it points to.
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		return resolved, nil
	}
	return exe, nil
}

// applyUpdate downloads, verifies and installs the asset for exe.
// Every step before the final rename leaves exe untouched.
func applyUpdate(ctx context.Context, exe string, loc location, proxy string, asset Asset) (err error) {
	if err := checkDirWritable(exe); err != nil {
		return err
	}
	assetLoc, err := loc.join(asset.URL)
	if err != nil {
		return fmt.Errorf("invalid asset url %q: %w", asset.URL, err)
	}
	cleanupStale(exe)
	staged := stagedPath(exe)
	if err := download(ctx, assetLoc, proxy, staged, asset); err != nil {
		return err
	}
	installed := false
	defer func() {
		if !installed {
			_ = os.Remove(staged)
		}
	}()
	if err := setPermissions(staged, exe); err != nil {
		return fmt.Errorf("cannot set permissions on the downloaded executable: %w", err)
	}
	if err := smokeTest(ctx, staged); err != nil {
		return err
	}
	if err := replaceExecutable(staged, exe); err != nil {
		return fmt.Errorf("cannot replace %s: %w", exe, err)
	}
	installed = true
	return nil
}

// checkDirWritable proves the update can create and rename files next to exe.
func checkDirWritable(exe string) error {
	dir := filepath.Dir(exe)
	f, err := os.CreateTemp(dir, ".gate-update-*")
	if err != nil {
		return fmt.Errorf("cannot write next to %s: %w", exe, err)
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

// smokeTest runs the staged executable, so an unusable build (wrong
// architecture, unsupported CPU, missing libraries) never replaces a working one.
func smokeTest(ctx context.Context, path string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, probeArgs...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("the downloaded executable does not run on this machine (%w): %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
