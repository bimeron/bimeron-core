package main

import (
	"encoding/json"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Constructed only for the authenticated origin after SOURCE has verified
// and held the fixed coordinator image and its runtime before launch.
// Custody outlives the origin socket and ends with the source operation.
type msiCoreUpdateCoordinatorCustody struct {
	mu                                       sync.Mutex
	origin, process                          windows.Handle
	operation, instance, imagePath, ownerSID string
	session                                  uint32
	earliestCreation                         uint64
	expires                                  time.Time
	releaseImage                             func()
}

func (c *msiCoreUpdateCoordinatorCustody) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.process != 0 {
		windows.CloseHandle(c.process)
		c.process = 0
	}
	if c.origin != 0 {
		windows.CloseHandle(c.origin)
		c.origin = 0
	}
	if c.releaseImage != nil {
		c.releaseImage()
		c.releaseImage = nil
	}
}

func (c *msiCoreUpdateCoordinatorCustody) register(req msiCoreUpdateRequest) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.process != 0 || c.origin == 0 || c.releaseImage == nil || c.earliestCreation == 0 ||
		req.Command != "register_msi_coordinator" || req.OperationID != c.operation ||
		req.SourceInstance != c.instance || !time.Now().Before(c.expires) {
		return false
	}
	state, err := windows.WaitForSingleObject(c.origin, 0)
	if err != nil || state != uint32(windows.WAIT_TIMEOUT) {
		return false
	}
	var payload struct {
		ProcessHandle string `json:"process_handle"`
	}
	if json.Unmarshal(req.Payload, &payload) != nil {
		return false
	}
	child, err := importMSICoreUpdateLaunchProcess(c.origin, payload.ProcessHandle)
	if err != nil {
		return false
	}
	if !c.checkChild(child.handle) {
		windows.CloseHandle(child.handle)
		return false
	}
	c.process = child.handle
	return true
}

func (c *msiCoreUpdateCoordinatorCustody) matchesPreparePeer(req msiCoreUpdateRequest, peer windows.Handle) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.process != 0 && c.releaseImage != nil && req.Command == "prepare_msi_core_update" &&
		req.OperationID == c.operation && req.SourceInstance == c.instance &&
		time.Now().Before(c.expires) && sameMSIProcessObject(c.process, peer) && c.checkChild(c.process)
}

func (c *msiCoreUpdateCoordinatorCustody) checkChild(process windows.Handle) bool {
	var created, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(process, &created, &exit, &kernel, &user) != nil ||
		(uint64(created.HighDateTime)<<32|uint64(created.LowDateTime)) <= c.earliestCreation {
		return false
	}
	var p [32768]uint16
	n := uint32(len(p))
	if windows.QueryFullProcessImageName(process, 0, &p[0], &n) != nil ||
		windows.UTF16ToString(p[:n]) != c.imagePath {
		return false
	}
	var token windows.Token
	if windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token) != nil {
		return false
	}
	defer token.Close()
	sid, err := token.GetTokenUser()
	if err != nil || sid.User.Sid.String() != c.ownerSID || token.IsElevated() {
		return false
	}
	var session, returned uint32
	if windows.GetTokenInformation(token, windows.TokenSessionId, (*byte)(unsafe.Pointer(&session)), 4, &returned) != nil ||
		session == 0 || session != c.session {
		return false
	}
	state, err := windows.WaitForSingleObject(process, 0)
	return err == nil && state == uint32(windows.WAIT_TIMEOUT)
}
