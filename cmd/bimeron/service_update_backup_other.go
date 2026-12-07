//go:build !windows

package main

import "os"

func removeRolledBackServiceBackup(path string) error {
	return os.Remove(path)
}
