package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bimeron/internal/problem"
)

func TestValidateProfileSizeBoundary(t *testing.T) {
	const limit = 65536
	const profile = "[Profile]\nVersion=1\n[AccessKey]\nHysteria2=hysteria2://host.example:8449?auth=fixture-pass&sni=name.example\n#"
	content := profile + strings.Repeat("x", limit-len(profile))
	path := filepath.Join(t.TempDir(), "profile.conf")
	for _, size := range []int{limit, limit + 1} {
		if size > limit {
			content += "x"
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() != int64(size) {
			t.Fatalf("file size = %d, want %d", info.Size(), size)
		}
		err = run([]string{"validate", path})
		if size == limit {
			if err != nil {
				t.Fatalf("validate %d bytes: %v", size, err)
			}
			t.Logf("%d bytes: accepted", size)
			continue
		}
		var p *problem.Error
		if !errors.As(err, &p) || p.Code != "file_too_large" {
			t.Fatalf("validate %d bytes: got %v, want file_too_large", size, err)
		}
		t.Logf("%d bytes: %s", size, p.Code)
	}
}
