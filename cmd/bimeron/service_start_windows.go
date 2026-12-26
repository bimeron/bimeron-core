//go:build windows

package main

import (
	"errors"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

func startOwnedService() error {
	_, owner, err := currentServiceOwner()
	if err != nil {
		return err
	}
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(manager)
	name, err := windows.UTF16PtrFromString(serviceName)
	if err != nil {
		return err
	}
	// Validate the same handle we start. On legacy installs, verify ownership
	// with query access before offering an elevated repair.
	h, err := windows.OpenService(manager, name, windows.SERVICE_QUERY_CONFIG|windows.SERVICE_START)
	denied := errors.Is(err, windows.ERROR_ACCESS_DENIED)
	if denied {
		h, err = windows.OpenService(manager, name, windows.SERVICE_QUERY_CONFIG)
	}
	if err != nil {
		return err
	}
	s := &mgr.Service{Name: serviceName, Handle: h}
	defer s.Close()
	if err := validateOwnedService(s, owner); err != nil {
		return err
	}
	if denied {
		return errServiceStartPermission
	}
	return s.Start()
}

func grantOwnerStart(h windows.Handle, owner string) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	updated, err := ownerStartACL(acl, owner)
	if err != nil || updated == acl {
		return err
	}
	return windows.SetSecurityInfo(h, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, updated, nil)
}

func ownerStartACL(acl *windows.ACL, owner string) (*windows.ACL, error) {
	if acl == nil {
		return nil, errors.New("missing service DACL")
	}
	sid, err := windows.StringToSid(owner)
	if err != nil {
		return nil, err
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return nil, err
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE && ace.Mask&(windows.SERVICE_START|windows.GENERIC_EXECUTE|windows.GENERIC_ALL) != 0 {
			return nil, errors.New("service start denied by policy")
		}
		if ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE && ace.Mask&windows.SERVICE_START != 0 && sid.Equals((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
			return acl, nil
		}
	}
	var pin runtime.Pinner
	pin.Pin(sid)
	defer pin.Unpin()
	return windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.SERVICE_START, AccessMode: windows.GRANT_ACCESS,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER, TrusteeValue: windows.TrusteeValueFromSID(sid)},
	}}, acl)
}
