//go:build windows && brokerproof

package control

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestBrokerProbeImage(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "copy.exe")
	if err = os.WriteFile(other, data, 0600); err != nil {
		t.Fatal(err)
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.SYNCHRONIZE, false, uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	for _, path := range []string{exe, other} {
		ptr, err := windows.UTF16PtrFromString(path)
		if err != nil {
			t.Fatal(err)
		}
		file, err := windows.CreateFile(ptr, windows.GENERIC_READ|windows.FILE_EXECUTE, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			t.Fatal(err)
		}
		var result probeResult
		compareBrokerImage(process, file, &result)
		windows.CloseHandle(file)
		t.Logf("same file=%v result=%+v", path == exe, result)
		if path == exe {
			if !result.Verified || len(result.Volume) != 16 || !restoreID(result.File) || result.Status != "00000000" {
				t.Fatal(result)
			}
		} else if result.Verified || result.Error != "image_mismatch" || result.Status == "" || result.File != "" || result.Volume != "" {
			t.Fatal(result)
		}
	}
}

func TestBrokerProbePaths(t *testing.T) {
	const root = `C:\Program Files`
	const dir = root + `\Bimeron`
	for _, pair := range [][2]string{{"", ""}, {dir, dir + "X"}, {dir + `\..\Other`, ""}, {`\\remote\Bimeron`, ""}, {root + "X" + `\Bimeron`, ""}, {dir + ":stream", ""}} {
		if brokerPath(root, pair[0], pair[1]) != "" {
			t.Fatal(pair)
		}
	}
	for _, pair := range [][2]string{{dir, ""}, {"", dir + `\`}, {dir, strings.ToLower(dir)}} {
		if brokerPath(root, pair[0], pair[1]) != dir+`\repair\bimeron-repair.exe` {
			t.Fatal(pair)
		}
	}
}

func TestBrokerProbeWire(t *testing.T) {
	for _, register := range []bool{false, true} {
		r := probeRequest{Version, strings.Repeat("a", 32), "probe_recovery_broker", strings.Repeat("b", 32), strings.Repeat("c", 32), 0, nil}
		if register {
			r.Command = "register_recovery_broker"
			r.GUI = 44
		}
		data, _ := json.Marshal(r)
		if got, ok := parseProbe(data, r.Instance, register); !ok || got != r {
			t.Fatal(got)
		}
		if _, ok := parseProbe(data, r.Instance, !register); ok {
			t.Fatal("wrong pipe")
		}
		if _, ok := parseProbe(data, "old", register); ok {
			t.Fatal("stale instance")
		}
		for _, extra := range []string{`"path":"copy"`, `"nonce":null`, `"broker_pid":12`, `"gui_pid":23`, `"ID":""`, `"recovery_identity":{}`} {
			if _, ok := parseProbe([]byte("{"+extra+","+string(data[1:])), r.Instance, register); ok {
				t.Fatal(extra)
			}
		}
	}
}

func TestBrokerProbePair(t *testing.T) {
	for _, first := range []bool{false, true} {
		p := new(brokerProbe)
		b := new(probePeer)
		ack := func() error { return nil }
		if first {
			if p.join("n", 4, 1, b, ack) == nil {
				t.Fatal("broker first")
			}
		}
		slot := p.join("n", 4, 1, nil, nil)
		if slot == nil || p.join("n", 4, 1, nil, nil) != nil || p.join("n", 5, 1, b, ack) != nil || p.join("n", 4, 2, b, ack) != nil || p.join("m", 4, 1, b, ack) != nil {
			t.Fatal("invalid pairing")
		}
		if !first && p.join("n", 4, 1, b, ack) != slot {
			t.Fatal("GUI first")
		}
		if p.join("n", 4, 1, b, ack) != nil || p.take(slot) != b || p.take(slot) != nil {
			t.Fatal("reuse")
		}
		if p.join("new", 4, 1, nil, nil) != nil {
			t.Fatal("overlapping verification")
		}
		p.expire(slot)
		next := p.join("new", 4, 1, nil, nil)
		p.expire(slot)
		if p.slot != next {
			t.Fatal("stale timer")
		}
		p.expire(next)
		if p.take(next) != nil || p.slot != nil {
			t.Fatal("expired")
		}
	}
}
