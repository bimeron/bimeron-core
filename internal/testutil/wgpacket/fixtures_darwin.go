// Package wgpacket pairs CLI documents with in-memory Apple packet profiles.
package wgpacket

import (
	"maps"
	"slices"
	"strings"
)

const Private = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
const Endpoint = "192.0.2.1:51820"

func Documents() map[string]string {
	const base = "[Interface]\nPrivateKey = " + Private + "\nAddress = 10.8.0.2/32\nDNS = 192.0.2.53\nMTU = 1380\n"
	const peer = "[Peer]\nPublicKey = AgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICE=\nEndpoint = " + Endpoint + "\nAllowedIPs = 0.0.0.0/0, ::/0\n"
	return map[string]string{
		"":    base + peer,
		"1.0": base + "Jc = 4\n" + peer,
		"1.5": base + "Jc = 4\nI1 = <b 0x0102><r 16><t>\n" + peer,
		"2.0": base + "S3 = 20\nS4 = 10\n" + peer,
		"3.0": base + "RekeyAfterTime = 100-140\n" + peer,
		"3.1": base + "RandomTrailers = true\nDisableCookies = true\n" + peer,
	}
}

// Profile flattens the CLI's section/key pairs without filling absent options.
func Profile(fields map[string]string) []byte {
	var b strings.Builder
	b.WriteString("[Profile]\nVersion = 1\nName = Fixture\n[AccessKey]\nType = wireguard\n")
	for _, id := range slices.Sorted(maps.Keys(fields)) {
		_, key, _ := strings.Cut(id, "/")
		b.WriteString(key + " = " + fields[id] + "\n")
	}
	return []byte(b.String())
}

// ExpectedAWG is independent of the document parser and CLI output.
func ExpectedAWG(version string) map[string]string {
	return map[string]map[string]string{
		"":    {},
		"1.0": {"Jc": "4"},
		"1.5": {"Jc": "4", "I1": "<b 0x0102><r 16><t>"},
		"2.0": {"S3": "20", "S4": "10"},
		"3.0": {"RekeyAfterTime": "100-140"},
		"3.1": {"RandomTrailers": "true", "DisableCookies": "true"},
	}[version]
}

func ExpectedFields(version string) map[string]string {
	fields := map[string]string{
		"Interface/PrivateKey": Private,
		"Interface/Address":    "10.8.0.2/32",
		"Interface/DNS":        "192.0.2.53",
		"Interface/MTU":        "1380",
		"Peer/PublicKey":       "AgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICE=",
		"Peer/Endpoint":        Endpoint,
		"Peer/AllowedIPs":      "0.0.0.0/0, ::/0",
	}
	for key, value := range ExpectedAWG(version) {
		fields["Interface/"+key] = value
	}
	return fields
}
