package main

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

func TestMSITargetGUIExactNoticeMembers(t *testing.T) {
	sha := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"MINIZ-LICENSE.txt", true}, {"MONOCYPHER-LICENSE.txt", true}, {"QT-GPL-3.0.txt", true},
		{"QT-LGPL-3.0.txt", true}, {"QT-NOTICE.txt", true}, {"qt-notice.txt", false},
		{"plugins/QT-NOTICE.txt", false}, {"OTHER.txt", false}, {"bimeron-installer-preflight.exp", false},
		{"bimeron-installer-preflight.lib", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manifest := struct {
				Schema       int              `json:"schema"`
				Architecture string           `json:"architecture"`
				Files        []msiRuntimeFile `json:"files"`
			}{1, "amd64", []msiRuntimeFile{{"bimeron-desktop.exe", 1, sha}, {tc.name, 1, sha}}}
			sort.Slice(manifest.Files, func(i, j int) bool { return manifest.Files[i].Path < manifest.Files[j].Path })
			data, err := json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			_, err = decodeTargetGUIInventory(append(data, '\n'), "amd64", sha)
			if (err == nil) != tc.want {
				t.Fatalf("admission=%v, want %v", err == nil, tc.want)
			}
		})
	}
}
