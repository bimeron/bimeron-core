package main

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

func TestMSITargetGUIExactPackageMembers(t *testing.T) {
	sha := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"MINIZ-LICENSE.txt", true}, {"MONOCYPHER-LICENSE.txt", true}, {"QT-GPL-3.0.txt", true},
		{"QT-LGPL-3.0.txt", true}, {"QT-NOTICE.txt", true}, {"qt-notice.txt", false},
		{"plugins/QT-NOTICE.txt", false}, {"OTHER.txt", false}, {"bimeron-installer-preflight.exp", false},
		{"bimeron-installer-preflight.lib", false},
		{"bimeron-core.exe", true}, {"repair/bimeron-repair.exe", true},
		{"CORE-LICENSE.txt", true}, {"THIRD_PARTY_NOTICES.txt", true},
		{"WINTUN-LICENSE.txt", true}, {"repair/WINTUN-LICENSE.txt", true},
		{"geodata/geoip.dat", true}, {"geodata/geosite.dat", true},
		{"geodata/LICENSE.txt", true}, {"geodata/release.json", true}, {"geodata/SOURCE.txt", true},
		{"repair/bimeron-core.exe", false}, {"bimeron-repair.exe", false},
		{"repair/other.exe", false}, {"repair/wintun-license.txt", false},
		{"geoip.dat", false}, {"geodata/other.dat", false}, {"geodata/other.json", false},
		{"Geodata/geosite.dat", false}, {"geodata/../geoip.dat", false},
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

func TestMSITargetGUIInstalledSizeLimit(t *testing.T) {
	sha := strings.Repeat("a", 64)
	for _, arch := range []string{"amd64", "arm64"} {
		for _, tc := range []struct {
			name        string
			core, geoIP int64
			want        bool
		}{
			{"at installed limit", 64 << 20, 32 << 20, true},
			{"over installed limit", 64 << 20, (32 << 20) + 1, false},
			{"over file limit", (64 << 20) + 1, 1, false},
		} {
			t.Run(arch+"/"+tc.name, func(t *testing.T) {
				inv := struct {
					Schema       int              `json:"schema"`
					Architecture string           `json:"architecture"`
					Files        []msiRuntimeFile `json:"files"`
				}{1, arch, []msiRuntimeFile{
					{"bimeron-core.exe", tc.core, sha},
					{"bimeron-desktop.exe", 64 << 20, sha},
					{"geodata/geoip.dat", tc.geoIP, sha},
				}}
				raw, err := json.Marshal(inv)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := decodeTargetGUIInventory(append(raw, '\n'), arch, sha); (err == nil) != tc.want {
					t.Fatalf("inventory error = %v, want admission %v", err, tc.want)
				}
			})
		}
	}
}
