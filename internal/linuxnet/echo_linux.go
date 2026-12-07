package linuxnet

import "net"

// SO_BINDTODEVICE restricts receives as well as sends.
func EchoIngress(*net.IPConn, string) (func([]byte) bool, error) {
	return func([]byte) bool { return true }, nil
}
