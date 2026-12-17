//go:build !windows

package update

import (
	"os"
	"syscall"
)

// stagedPath is the download target next to exe: the same filesystem, so the
// final rename is atomic.
func stagedPath(exe string) string { return exe + ".new" }

// cleanupStale removes a download left by an interrupted update.
func cleanupStale(exe string) { _ = os.Remove(stagedPath(exe)) }

// setPermissions gives path the mode (and, when running as root, the owner)
// of ref.
func setPermissions(path, ref string) error {
	info, err := os.Stat(ref)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, info.Mode().Perm()); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			if err := os.Chown(path, int(st.Uid), int(st.Gid)); err != nil {
				return err
			}
		}
	}
	return nil
}

// replaceExecutable atomically renames the staged file over exe. The running
// process keeps its old inode through /proc/self/exe (or the open image).
func replaceExecutable(staged, exe string) error { return os.Rename(staged, exe) }
