package release

import "testing"

func TestNativeRunnerFlags(t *testing.T) {
	const enable = " -X bimeron/internal/xrayjson.nativePrototype=enabled"
	for _, tc := range []struct{ os, arch, want string }{
		{"windows", "amd64", enable},
		{"windows", "arm64", enable},
		{"linux", "amd64", enable},
		{"linux", "arm64", enable},
		{"darwin", "amd64", ""},
		{"darwin", "arm64", ""},
		{"android", "arm64", ""},
		{"linux", "386", ""},
		{"windows", "arm", ""},
	} {
		if got := NativeRunnerFlags(tc.os, tc.arch); got != tc.want {
			t.Errorf("%s/%s flags = %q, want %q", tc.os, tc.arch, got, tc.want)
		}
	}
}
