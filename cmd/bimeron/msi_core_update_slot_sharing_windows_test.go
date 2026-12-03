package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestMSICoreUpdateSlotRenameSharing(t *testing.T) {
	for _, tc := range []struct {
		name, object string
		share        uint32
		blocked      bool
	}{
		{"ancestor held", "ancestor", windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE, false},
		{"parent held read only", "parent", windows.FILE_SHARE_READ, true},
		{"parent held without delete sharing", "parent", windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE, false},
		{"staging held without delete sharing", "stage", windows.FILE_SHARE_READ, true},
		{"staging held with delete sharing", "stage", windows.FILE_SHARE_READ | windows.FILE_SHARE_DELETE, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			parent := filepath.Join(root, "coordinators")
			stage := filepath.Join(parent, "stage")
			dest := filepath.Join(parent, "digest")
			if err := os.MkdirAll(stage, 0700); err != nil {
				t.Fatal(err)
			}
			object := map[string]string{"ancestor": root, "parent": parent, "stage": stage}[tc.object]
			ptr := windows.StringToUTF16Ptr(object)
			h, err := windows.CreateFile(ptr, windows.GENERIC_READ, tc.share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
			if err != nil {
				t.Fatalf("hold %s %s: %v", tc.object, object, err)
			}
			defer windows.CloseHandle(h)
			err = windows.MoveFileEx(windows.StringToUTF16Ptr(stage), windows.StringToUTF16Ptr(dest), windows.MOVEFILE_WRITE_THROUGH)
			t.Logf("MoveFileEx source=%s destination=%s held_role=%s held_path=%s share=%#x error=%v (sharing violation=%t)", stage, dest, tc.object, object, tc.share, err, errors.Is(err, windows.ERROR_SHARING_VIOLATION))
			if tc.blocked && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) || !tc.blocked && err != nil {
				t.Fatalf("unexpected result: %v", err)
			}
			if tc.object == "parent" && !tc.blocked {
				err := windows.MoveFileEx(windows.StringToUTF16Ptr(parent), windows.StringToUTF16Ptr(parent+".moved"), windows.MOVEFILE_WRITE_THROUGH)
				t.Logf("MoveFileEx held parent=%s share=%#x error=%v", parent, tc.share, err)
				if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
					t.Fatalf("held parent rename was not blocked: %v", err)
				}
			}
		})
	}
}
