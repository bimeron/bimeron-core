//go:build !linux && !windows

package xrayjson

import "errors"

func openSelf() (string, string, func(), error) {
	return "", "", nil, errors.New("XRAY_JSON process unavailable on this platform")
}
