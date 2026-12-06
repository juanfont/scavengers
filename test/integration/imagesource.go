package integration

import (
	"fmt"
	"os"
	"path/filepath"
)

// airgapFiles are what an images directory must hold.
var airgapFiles = []string{"k3s-airgap-images-amd64.tar.zst", "busybox.tar", "kueue.tar"}

// netbinFiles are the stock binaries for the donor's own tailnet.
var netbinFiles = []string{"headscale", "tailscale", "tailscaled"}

// imageSource says where the nodes get their images. An empty dir means
// the nodes pull from the registries, as on a runner with internet.
type imageSource struct {
	dir string
}

func (s imageSource) pull() bool { return s.dir == "" }

// mount is the docker run arguments that give a node the images directory.
// A pulling node gets none.
func (s imageSource) mount() []string {
	if s.pull() {
		return nil
	}
	return []string{"-v", s.dir + ":/var/lib/rancher/k3s/agent/images:ro"}
}

// chooseImageSource picks the source from SCAV_IT_IMAGES. When it is set the
// directory must hold the air-gap files, and an error says what is missing.
func chooseImageSource(images string, exists func(string) bool) (imageSource, error) {
	if images == "" {
		return imageSource{}, nil
	}
	for _, f := range airgapFiles {
		if !exists(filepath.Join(images, f)) {
			return imageSource{}, fmt.Errorf("SCAV_IT_IMAGES: %s not found in %s", f, images)
		}
	}
	return imageSource{dir: images}, nil
}

// chooseNetbin picks the directory of stock binaries, from SCAV_IT_NETBIN or
// netbin inside the images directory. An empty result comes with the reason
// the server tests skip.
func chooseNetbin(env string, src imageSource, exists func(string) bool) (dir, skip string) {
	if env != "" {
		return env, ""
	}
	if !src.pull() && exists(filepath.Join(src.dir, "netbin")) {
		return filepath.Join(src.dir, "netbin"), ""
	}
	return "", "SCAV_IT_NETBIN is not set and SCAV_IT_IMAGES has no netbin; see test/integration/README.md"
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
