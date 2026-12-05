package nvml

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

var kernelModuleVersion = regexp.MustCompile(`Kernel Module(?:\s+for\s+\S+)?\s+(\d+(?:\.\d+)+)`)

// DriverMismatch reports whether the kernel module version in
// <procRoot>/driver/nvidia/version differs from userspaceVersion.
// A missing file or an unparsable one is an error.
func DriverMismatch(procRoot, userspaceVersion string) (bool, error) {
	b, err := os.ReadFile(filepath.Join(procRoot, "driver", "nvidia", "version"))
	if err != nil {
		return false, fmt.Errorf("reading nvidia kernel module version: %w", err)
	}
	m := kernelModuleVersion.FindSubmatch(b)
	if m == nil {
		return false, fmt.Errorf("no kernel module version in %q", string(b))
	}
	return string(m[1]) != userspaceVersion, nil
}
