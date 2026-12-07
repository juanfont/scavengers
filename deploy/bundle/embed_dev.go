//go:build !release

package bundle

// K3s returns false in a build without the release tag.
func K3s() (File, bool) { return File{}, false }

// Hook returns false in a build without the release tag.
func Hook() (File, bool) { return File{}, false }
