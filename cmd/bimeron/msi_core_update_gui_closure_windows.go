package main

import (
	"errors"
	"io/fs"
	"path/filepath"

	"bimeron/internal/control"
)

// Keep each verified installed member and its path held until SOURCE releases
// the WTS child. The caller supplies inventory from its verified staged MSI.
func holdInstalledMSIGUI(gui string, inventory []msiRuntimeFile) (func(), error) {
	root := filepath.Dir(gui)
	releaseRoot, err := control.LockRepairDirectory(root)
	if err != nil {
		return nil, err
	}
	releases := []func(){releaseRoot}
	release := func() {
		for i := len(releases) - 1; i >= 0; i-- {
			releases[i]()
		}
	}
	wanted := make(map[string]msiRuntimeFile, len(inventory))
	dirs := map[string]bool{root: true}
	for _, entry := range inventory {
		name := filepath.Join(root, filepath.FromSlash(entry.Path))
		wanted[name] = entry
		for parent := filepath.Dir(name); parent != root; parent = filepath.Dir(parent) {
			dirs[parent] = true
		}
	}
	err = filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && dirs[name] {
			if name == root {
				return nil
			}
			unlock, err := control.LockRepairDirectory(name)
			if err != nil {
				return err
			}
			releases = append(releases, unlock)
			return nil
		}
		expected, ok := wanted[name]
		if !ok || !entry.Type().IsRegular() {
			return errors.New("unexpected installed GUI runtime object")
		}
		unlock, err := control.LockRepairImage(name)
		if err != nil {
			return err
		}
		releases = append(releases, unlock)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		digest, err := regularFileSHA256(name)
		if err != nil || info.Size() != expected.Size || digest != expected.SHA256 {
			return errors.New("installed GUI runtime member mismatch")
		}
		delete(wanted, name)
		return nil
	})
	if err != nil || len(wanted) != 0 {
		release()
		return nil, errors.Join(errors.New("installed GUI runtime closure unavailable"), err)
	}
	return release, nil
}
