package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// This executable fixture exists only in go test binaries. It simulates
// journal/terminal outcomes and cannot launch MSI, update Core, or use SCM.
func TestMSICoreUpdateDesktopFixture(t *testing.T) {
	mode := os.Getenv("BIMERON_QA91_MODE")
	if mode == "" {
		t.Skip("external fixture is opt-in")
	}
	const path = `\\.\pipe\Bimeron.QA91.MsiUpdate.Fixture.V1`
	const mask = 0x12019b
	id := strings.Repeat("a", 32)
	if mode != "server" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, err := winio.DialPipeAccess(ctx, path, mask)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		dec := json.NewDecoder(c)
		send := func(command, payload string, body string) {
			t.Helper()
			frame := fmt.Sprintf(`{"contract":1,"command":%q,"id":%q,"operation_id":%q,"source_instance":%q,"payload":%s}`+"\n", command, id, id, id, payload)
			if _, err := c.Write([]byte(frame + body)); err != nil {
				t.Fatal(err)
			}
		}
		expect := func(outcome, phase string) {
			t.Helper()
			var result msiCoreUpdateResponse
			if err := dec.Decode(&result); err != nil || result.MSIOutcome != outcome || result.CorePhase != phase || result.OperationID != id {
				t.Fatalf("unexpected fixture response: %+v %v", result, err)
			}
		}
		switch mode {
		case "coordinator":
			send("prepare_msi_core_update", `{"document_lengths":[1,1,1,1]}`, strings.Repeat("x", 360))
			expect("pending", "prepared")
			send("record_msi_core_update_terminal", `{"exit_code":0}`, "")
			expect("terminal_success", "eligible")
		case "query":
			send("query_msi_core_update", "{}", "")
			expect("terminal_success", "recovery")
		case "reconnect":
			send("record_msi_core_update_terminal", `{"exit_code":0}`, "")
			if err := dec.Decode(&msiCoreUpdateResponse{}); err == nil {
				t.Fatal("reconnect received a reply")
			}
		case "denied":
			_, _ = c.Write([]byte("{}\n"))
			if err := dec.Decode(&msiCoreUpdateResponse{}); err == nil {
				t.Fatal("foreign executable received a reply")
			}
		default:
			t.Fatal("unknown fixture mode")
		}
		return
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := u.User.Sid.String()

	// This fixture server and CLI run under the same operator SID. The
	// listener needs create-instance; use a distinct ACL from production.
	sddl := "O:" + sid + "D:P(A;;GA;;;" + sid + ")(A;;GA;;;SY)"
	l, err := winio.ListenPipe(path, &winio.PipeConfig{SecurityDescriptor: sddl})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	coord := os.Getenv("BIMERON_QA91_COORD_SHA256")
	gui := os.Getenv("BIMERON_QA91_GUI_SHA256")
	if !restoreHex(coord, 64) || !restoreHex(gui, 64) || coord == gui {
		t.Fatal("distinct fixture client hashes required")
	}
	t.Log("READY", path, sddl)
	eligible := false
	for range 4 {
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		serveMSICoreUpdateAssociation(c, func(conn net.Conn) (msiCoreUpdatePeer, func(), error) {
			deny := errors.New("fixture peer not pinned")
			var pid uint32
			fd, ok := conn.(interface{ Fd() uintptr })
			if !ok || windows.GetNamedPipeClientProcessId(windows.Handle(fd.Fd()), &pid) != nil || pid == 0 {
				return msiCoreUpdatePeer{}, nil, deny
			}
			h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
			if err != nil {
				return msiCoreUpdatePeer{}, nil, deny
			}
			closePeer := func() { windows.CloseHandle(h) }
			var text [32768]uint16
			n := uint32(len(text))
			if windows.QueryFullProcessImageName(h, 0, &text[0], &n) != nil {
				closePeer()
				return msiCoreUpdatePeer{}, nil, deny
			}
			image, err := regularFileSHA256(windows.UTF16ToString(text[:n]))
			if err != nil {
				closePeer()
				return msiCoreUpdatePeer{}, nil, deny
			}
			switch image {
			case coord:
				return msiCoreUpdatePeer{prepare: func(req msiCoreUpdateRequest, r *bufio.Reader) (time.Time, *msiCoreUpdateStagedIdentity, bool) {
					if req.OperationID != id || req.SourceInstance != id || string(req.Payload) != `{"document_lengths":[1,1,1,1]}` {
						return time.Time{}, nil, false
					}
					docs, e := readMSICoreUpdateDocuments(r, [4]int{1, 1, 1, 1})
					for _, d := range docs {
						if string(d.data) != "x" || string(d.signature) != strings.Repeat("x", 89) {
							return time.Time{}, nil, false
						}
					}
					return time.Now().Add(time.Minute), nil, e == nil
				}, terminal: func(req msiCoreUpdateRequest) (msiCoreUpdateObservation, bool) {
					eligible = string(req.Payload) == `{"exit_code":0}`
					return msiCoreUpdateObservation{"terminal_success", "eligible"}, eligible
				}}, closePeer, nil
			case gui:
				return msiCoreUpdatePeer{query: func(req msiCoreUpdateRequest) (msiCoreUpdateObservation, bool) {
					return msiCoreUpdateObservation{"terminal_success", "eligible"}, eligible && req.OperationID == id && req.SourceInstance == id
				}}, closePeer, nil
			default:
				closePeer()
				return msiCoreUpdatePeer{}, nil, deny
			}
		}, 10*time.Second)
	}
	if !eligible {
		t.Fatal("fixture did not receive terminal")
	}
}
