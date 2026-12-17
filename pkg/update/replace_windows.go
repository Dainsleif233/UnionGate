//go:build windows

package update

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// stagedPath keeps the .exe extension so the staged file runs like any other.
func stagedPath(exe string) string {
	ext := filepath.Ext(exe)
	return strings.TrimSuffix(exe, ext) + ".new" + ext
}

// cleanupStale removes leftovers of an earlier update. A file still locked by
// an old process is left to the next update.
func cleanupStale(exe string) {
	_ = os.Remove(stagedPath(exe))
	_ = os.Remove(exe + ".old")
}

// setPermissions does nothing: the new file inherits the directory ACL.
func setPermissions(path, ref string) error { return nil }

// replaceExecutable renames the running exe out of the way and the staged file
// into its place. Windows allows renaming (but not deleting) a running image.
func replaceExecutable(staged, exe string) error {
	old := exe + ".old"
	if err := removeWithRetry(old, 30*time.Second); err != nil {
		return err
	}
	if err := os.Rename(exe, old); err != nil {
		return err
	}
	if err := os.Rename(staged, exe); err != nil {
		// Put the working executable back.
		_ = os.Rename(old, exe)
		return err
	}
	return nil
}

func removeWithRetry(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := os.Remove(path)
		if err == nil || os.IsNotExist(err) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("cannot remove %s (is another Gate process still running?): %w", path, err)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
