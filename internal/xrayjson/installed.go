package xrayjson

import "errors"

// ChildCommand is private to Core and carries no profile data on the command line.
const ChildCommand = "xray-child"

// nativePrototype is opt-in for local validation builds and remains off in releases.
var nativePrototype string

func NativePrototype() bool { return nativePrototype == "enabled" }

func OpenSelf() (string, string, func(), error) {
	if !NativePrototype() {
		return "", "", nil, errors.New("native XRAY_JSON prototype is disabled")
	}
	return openSelf()
}
