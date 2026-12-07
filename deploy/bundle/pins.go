// Package bundle holds the files a release build carries inside it.
// A build without the release tag carries none.
package bundle

// K3sVersion and K3sSHA256 pin the k3s binary for amd64. The hash is the k3s
// line of the release's sha256sum-amd64.txt.
const (
	K3sVersion = "v1.37.3+k3s1"
	K3sSHA256  = "08ff1663d3e1aa392785c3d8928a33b296ccb6753037e00b490ce35a9810ec3c"
)

// File is one embedded binary and the hash it must have.
type File struct {
	Name    string
	Version string
	SHA256  string
	Data    []byte
}
