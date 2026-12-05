package runtime

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// KillCgroup writes 1 to <cgroupRoot>/<path>/cgroup.kill, which SIGKILLs
// every process in the cgroup and its children. A cgroup that is already
// gone is not an error.
func KillCgroup(cgroupRoot, path string) error {
	err := os.WriteFile(filepath.Join(cgroupRoot, path, "cgroup.kill"), []byte("1"), 0o200)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
