package integration

import (
	"slices"
	"strings"
	"testing"
)

func existsIn(files ...string) func(string) bool {
	return func(p string) bool { return slices.Contains(files, p) }
}

func TestImageSourceUnsetPulls(t *testing.T) {
	src, err := chooseImageSource("", existsIn())
	if err != nil {
		t.Fatal(err)
	}
	if !src.pull() {
		t.Fatal("unset SCAV_IT_IMAGES should pull")
	}
	if len(src.mount()) != 0 {
		t.Fatalf("a pulling node gets no mount, got %v", src.mount())
	}
}

func TestImageSourceSetMounts(t *testing.T) {
	src, err := chooseImageSource("/im", existsIn("/im/k3s-airgap-images-amd64.tar.zst", "/im/busybox.tar", "/im/kueue.tar"))
	if err != nil {
		t.Fatal(err)
	}
	if src.pull() {
		t.Fatal("set SCAV_IT_IMAGES should not pull")
	}
	want := []string{"-v", "/im:/var/lib/rancher/k3s/agent/images:ro"}
	if !slices.Equal(src.mount(), want) {
		t.Fatalf("mount = %v, want %v", src.mount(), want)
	}
}

func TestImageSourceSetButIncompleteFails(t *testing.T) {
	_, err := chooseImageSource("/im", existsIn("/im/busybox.tar"))
	if err == nil || !strings.Contains(err.Error(), "k3s-airgap-images-amd64.tar.zst") {
		t.Fatalf("want an error naming the missing file, got %v", err)
	}
}

func TestNetbinChoice(t *testing.T) {
	air := imageSource{dir: "/im"}
	if d, s := chooseNetbin("/x", imageSource{}, existsIn()); d != "/x" || s != "" {
		t.Fatalf("env wins, got %q %q", d, s)
	}
	if d, s := chooseNetbin("", air, existsIn("/im/netbin")); d != "/im/netbin" || s != "" {
		t.Fatalf("netbin in images, got %q %q", d, s)
	}
	if d, s := chooseNetbin("", air, existsIn()); d != "" || s == "" {
		t.Fatalf("want a skip reason, got %q %q", d, s)
	}
	// With no images directory there is no relative "netbin" to fall back to.
	if d, s := chooseNetbin("", imageSource{}, existsIn("netbin")); d != "" || s == "" {
		t.Fatalf("pull mode without env must skip, got %q %q", d, s)
	}
}
