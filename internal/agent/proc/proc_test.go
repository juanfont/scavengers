package proc

import (
	"errors"
	"io/fs"
	"os"
	"testing"
)

const testID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestContainerOf(t *testing.T) {
	tests := []struct {
		name   string
		pid    int
		wantID string
		wantOK bool
	}{
		{"systemd driver", 100, testID, true},
		{"cgroupfs driver", 101, testID, true},
		{"login session", 102, "", false},
		{"no v2 line", 103, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, ok, err := ContainerOf("testdata", tt.pid)
			if err != nil {
				t.Fatal(err)
			}
			if id != tt.wantID || ok != tt.wantOK {
				t.Errorf("got (%q, %v), want (%q, %v)", id, ok, tt.wantID, tt.wantOK)
			}
		})
	}
}

func TestContainerOfMissing(t *testing.T) {
	_, _, err := ContainerOf("testdata", 999)
	if !os.IsNotExist(err) || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("want not-exist error, got %v", err)
	}
}

func TestStartTime(t *testing.T) {
	tests := []struct {
		name string
		pid  int
		want uint64
	}{
		{"plain comm", 100, 5555},
		{"comm with space and paren", 104, 987654321},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := StartTime("testdata", tt.pid)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("got %d, want %d", got, tt.want)
			}
		})
	}
}

func TestStartTimeMissing(t *testing.T) {
	_, err := StartTime("testdata", 999)
	if !os.IsNotExist(err) || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("want not-exist error, got %v", err)
	}
}

func TestCgroupPath(t *testing.T) {
	got, err := CgroupPath("testdata", 100)
	if err != nil {
		t.Fatal(err)
	}
	want := "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1234.slice/cri-containerd-" + testID + ".scope"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestCgroupPathNoV2(t *testing.T) {
	if _, err := CgroupPath("testdata", 103); err == nil {
		t.Fatal("want error for pid without a 0:: line")
	}
}

func TestCgroupPathMissing(t *testing.T) {
	_, err := CgroupPath("testdata", 999)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("want not-exist error, got %v", err)
	}
}
