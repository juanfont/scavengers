package nvml

import "testing"

func TestDriverMismatch(t *testing.T) {
	tests := []struct {
		name, root, user string
		want, wantErr    bool
	}{
		{"differs", "testdata/proc", "570.124.06", true, false},
		{"same", "testdata/proc", "570.86.15", false, false},
		{"open module same", "testdata/procopen", "570.86.15", false, false},
		{"open module differs", "testdata/procopen", "575.1", true, false},
		{"no version", "testdata/procbad", "570.86.15", false, true},
		{"missing file", "testdata/nope", "570.86.15", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DriverMismatch(tt.root, tt.user)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Fatalf("got %v, %v", got, err)
			}
		})
	}
}
