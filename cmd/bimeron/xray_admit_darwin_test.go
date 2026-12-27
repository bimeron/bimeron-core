//go:build darwin && !ios

package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

type appleAdmissionReadFailure struct{}

func (appleAdmissionReadFailure) Read([]byte) (int, error) {
	return 0, errors.New("private fixture")
}

func TestAppleXrayAdmitCLI(t *testing.T) {
	const record = `{"version":1,"kind":"XRAY_JSON","config":{"dns":{"servers":["https://example.test/query"]},"outbounds":[{"protocol":"blackhole","tag":"private fixture"}]}}`
	limit := record + strings.Repeat(" ", 65536-len(record))
	for _, tc := range []struct {
		args  []string
		input io.Reader
		code  string
	}{
		{nil, strings.NewReader("{}"), "entry_invalid"},
		{nil, strings.NewReader(limit), "ok"},
		{nil, strings.NewReader(limit + " "), "source_limit_exceeded"},
		{nil, strings.NewReader(strings.Replace(record, `"tag"`, `"tag":"private fixture","tag"`, 1)), "duplicate_key"},
		{nil, strings.NewReader(strings.Replace(record, "blackhole", "wireguard", 1)), "unsupported_xray_feature"},
		{nil, strings.NewReader(strings.Replace(record, `"dns"`, `"routing":{"rules":[{"outboundTag":"missing"}]},"dns"`, 1)), "unresolved_outbound_tag"},
		{nil, strings.NewReader(strings.Replace(record, `"version":1`, `"version":2`, 1)), "unsupported_xray_record_version"},
		{nil, appleAdmissionReadFailure{}, "source_read_failed"},
		{[]string{"private fixture"}, nil, "invalid_arguments"},
	} {
		var output bytes.Buffer
		if err := xrayAdmit(tc.args, tc.input, &output); err != nil {
			t.Fatalf("expected structured response for %s", tc.code)
		}
		if output.String() != `{"version":1,"code":"`+tc.code+"\"}\n" {
			t.Errorf("expected code-only response for %s", tc.code)
		}
	}
}
