package release

// NativeRunnerFlags enables the restricted child only on Desktop targets.
func NativeRunnerFlags(goos, arch string) string {
	if arch != "amd64" && arch != "arm64" {
		return ""
	}
	const enable = " -X bimeron/internal/xrayjson.nativePrototype=enabled"
	switch goos {
	case "windows", "linux":
		return enable
	}
	return ""
}
