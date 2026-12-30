//go:build windows

package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"bimeron/internal/killswitch"
	"bimeron/internal/routing"
	"bimeron/internal/windowsnet"
	stack "github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/device/tun"
	"golang.org/x/sys/windows"
	winTun "golang.zx2c4.com/wireguard/tun"
	netstack "gvisor.dev/gvisor/pkg/tcpip/stack"
)

// windowsPlatform owns the kill switch for a whole run. Acquire installs it
// before any session traffic, each Open re-arms it for the new adapter, and the
// release returned by Acquire removes it unless RetainProtection was called.
type windowsPlatform struct {
	updateResume     *updateResume
	killSwitch       bool
	strictInbound    bool
	policy           *routing.Policy
	disableIPv6      bool
	protectForwarded bool
	guard            interface {
		Detach() error
		Close() error
	}
	retain        bool
	releaseErr    error // read after release returns
	wintun        *ServiceWintun
	wintunMode    string
	wintunPrepare *wintunPreparation
	wintunGUID    windows.GUID
}

var _ protectedPlatform = (*windowsPlatform)(nil)

func init() { winTun.WintunTunnelType = windowsnet.TunnelType }

func newPlatform(c SessionConfig) platform {
	return &windowsPlatform{updateResume: c.updateResume, killSwitch: c.KillSwitch, strictInbound: c.InboundPolicy == "strict", policy: c.Policy, disableIPv6: c.DisableIPv6, protectForwarded: c.ForwardedTraffic != "off"}
}
func (p *windowsPlatform) Protected() bool     { return p.guard != nil }
func (p *windowsPlatform) RetainProtection()   { p.retain = true }
func (p *windowsPlatform) ReleaseError() error { return p.releaseErr }
func (p *windowsPlatform) Acquire(ctx context.Context) (func(), error) {
	if !windowsnet.Elevated() {
		return nil, fault("administrator_required", false)
	}
	if err := checkWintunDLL(); err != nil {
		return nil, err
	}
	if p.wintun != nil {
		p.wintunMode, p.wintunPrepare = p.wintun.beginConnection()
	}
	release, err := windowsnet.Acquire()
	if err != nil {
		return nil, fault("session_lock_failed", false)
	}
	// Never implicitly remove protection retained after a crashed session.
	if pending, inspectErr := killswitch.NativePending(); inspectErr != nil || pending {
		release()
		return nil, fault("ikev2_protection_pending_run_recover", false)
	}
	if p.updateResume != nil && !p.updateResume.matches() {
		release()
		return nil, ErrUpdateResumeConflict
	}
	if !p.killSwitch {
		pending, err := killswitch.Pending()
		if err != nil {
			release()
			return nil, fault("kill_switch_inspect_failed", false)
		}
		if pending {
			release()
			return nil, fault("kill_switch_pending_run_recover", false)
		}
	} else {
		// Protect the run before Inspect, key resolution, DNS or transport
		// traffic. Without an adapter yet, only the tunnel permit is missing;
		// the arm replaces protection retained by an earlier process in place.
		guard, err := killswitch.Arm(0, p.policy, p.disableIPv6, p.protectForwarded, p.strictInbound)
		if err != nil {
			release()
			return nil, fault("kill_switch_arm_failed_run_recover", false)
		}
		p.guard, p.retain, p.releaseErr = guard, false, nil
	}
	return func() {
		if p.guard != nil {
			if p.retain {
				p.releaseErr = p.guard.Detach()
			} else {
				// A failed removal leaves the persistent filters installed:
				// the system stays fail-closed until Recover.
				p.releaseErr = p.guard.Close()
			}
		}
		release()
	}, nil
}
func (p *windowsPlatform) Inspect(ctx context.Context, name string, startup bool) (networkPath, error) {
	var idle windows.GUID
	if p.wintun != nil && startup {
		if err := p.wintunPrepare.wait(ctx, p.wintunMode); err != nil {
			p.wintunPrepare = nil
			return networkPath{}, err
		}
		p.wintunPrepare = nil
		idle = p.wintun.idleGUID()
	}
	if p.wintun != nil && !startup {
		if _, err := windowsnet.TunnelInterface(p.wintunGUID, name); err != nil {
			return networkPath{}, fault("tunnel_adapter_lost", false)
		}
	}
	s, err := windowsnet.ObserveWithIdleAdapter(ctx, name, startup, idle, idle != (windows.GUID{}) && p.wintunMode != WintunPerConnect)
	if err != nil {
		return networkPath{}, windowsInspectionError(err)
	}
	identity, _ := json.Marshal(s)
	return networkPath{identity: string(identity), dns: s.DNS, echo: s.EchoIngress, dialer: net.Dialer{Timeout: 15 * time.Second, Control: windowsnet.BoundDialer(s)}}, nil
}

func windowsInspectionError(err error) error {
	if errors.Is(err, windowsnet.ErrDNSJournalPending) {
		return fault(windowsnet.ErrDNSJournalPending.Error(), false)
	}

	if errors.Is(err, windowsnet.ErrDNSRestoreUnconfirmed) {
		return fault("dns_restore_unconfirmed", false)
	}
	if strings.Contains(err.Error(), "DNS recovery failed") {
		return fault("dns_recovery_failed", false)
	}
	if strings.Contains(err.Error(), "Tunnel adapter disappeared") {
		return fault("tunnel_adapter_lost", false)
	}
	if strings.Contains(err.Error(), "Tunnel name is already in use") {
		return fault("adapter_name_in_use", false)
	}
	if strings.Contains(err.Error(), "Existing NRPT rules") {
		return fault("conflicting_dns_policy", false)
	}
	return fault("network_inspect_failed", true)
}

func (p *windowsPlatform) Open(ctx context.Context, c SessionConfig, h *flowRouter, report func(string, string)) (result link, err error) {
	owned := &cleanup{}
	defer func() {
		if err != nil {
			if cleanupErr := owned.Close(); cleanupErr != nil && err.Error() != "dns_restore_unconfirmed" {
				err = cleanupErr
			}
		}
	}()
	report("adapter_create", "Opening Wintun tunnel")
	var guid windows.GUID
	var index int
	var endpoint netstack.LinkEndpoint
	var adapter *ownedWintun
	canRetain := p.wintunMode != WintunPerConnect
	renameOnSetup := false
	if p.wintun != nil {
		adapter, err = p.wintun.take(ctx, p.wintunMode)
		if err != nil {
			return nil, err
		}
		start := time.Now()
		if adapter == nil {
			guid, err = requestedWintunGUID(c.Name)
			if err != nil {
				return nil, err
			}
			adapter, err = createIdleWintun(guid)
			if err != nil {
				return nil, err
			}
			renameOnSetup = true
			report("adapter_create_timing", fmt.Sprintf("Wintun adapter created in %d ms", time.Since(start).Milliseconds()))
		}
		owned.add(func() error {
			if canRetain && p.wintun.retain(adapter) {
				return nil
			}
			return adapter.close()
		})
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		guid = adapter.guid
		alias := c.Name
		if renameOnSetup {
			alias = idleWintunAlias(guid)
		}
		index, err = adapter.index(alias)
		if err != nil {
			canRetain = false
			return nil, err
		}
		start = time.Now()
		var closePackets func() error
		endpoint, closePackets, err = adapter.openPackets(uint32(c.MTU))
		if err != nil {
			canRetain = false
			return nil, fault("adapter_create_failed", false)
		}
		owned.add(func() error {
			err := closePackets()
			if err != nil {
				canRetain = false
			}
			return err
		})
		report("adapter_session_timing", fmt.Sprintf("Wintun packet session started in %d ms", time.Since(start).Milliseconds()))
	} else {
		start := time.Now()
		guid, err = requestedWintunGUID(c.Name)
		if err != nil {
			return nil, err
		}
		winTun.WintunStaticRequestedGUID = &guid
		d, openErr := tun.Open(c.Name, uint32(c.MTU))
		winTun.WintunStaticRequestedGUID = nil
		if openErr != nil {
			return nil, fault("adapter_create_failed", false)
		}
		owned.add(func() error { d.Close(); return nil })
		endpoint = d
		report("adapter_create_timing", fmt.Sprintf("Wintun adapter and packet session started in %d ms", time.Since(start).Milliseconds()))
		index, err = windowsnet.TunnelInterface(guid, c.Name)
		if errors.Is(err, windowsnet.ErrTunnelNameTaken) {
			return nil, fault("adapter_name_in_use", false)
		}
		if err != nil {
			return nil, fault("adapter_lookup_failed", false)
		}
	}
	s, err := stack.CreateStack(&stack.Config{LinkEndpoint: endpoint, TransportHandler: h})
	if err != nil {
		return nil, fault("packet_stack_failed", false)
	}
	owned.add(func() error { s.Close(); return nil })
	owned.add(func() error { h.Close(); return nil })
	// Re-arm before network setup so the tunnel is permitted the moment it
	// is configured. Neither rollback nor Close removes run protection.
	if p.guard != nil {
		report("kill_switch_arm", "Installing persistent Windows protection")
		armed, armErr := killswitch.Arm(index, p.policy, p.disableIPv6, p.protectForwarded, p.strictInbound)
		if armErr != nil {
			// The failed attempt removed only itself; the previous set remains.
			return nil, fault("kill_switch_arm_failed_run_recover", false)
		}
		// The new set replaced the previous rules; only its session is left.
		p.replaceGuard(armed, report)
		report("kill_switch_active", "Kill switch active; protection survives process termination")
		// Withdraw the interface permit before returning the adapter to idle
		// or releasing its LUID. The rest of the protection stays active.
		owned.add(func() error {
			if p.guard == nil {
				return nil
			}
			early, err := killswitch.Arm(0, p.policy, p.disableIPv6, p.protectForwarded, p.strictInbound)
			if err != nil {
				canRetain = false
				return err
			}
			p.replaceGuard(early, report)
			return nil
		})
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, fault("session_id_failed", false)
	}
	nc := windowsnet.Config{Name: c.Name, Tag: "BimeronCore:" + hex.EncodeToString(random[:]), Index: index, GUID: guid, MTU: c.MTU}
	if p.wintun != nil {
		nc.AdapterGUID = guid.String()
		nc.RenameAdapter = renameOnSetup
		if renameOnSetup {
			nc.InitialAlias = idleWintunAlias(guid)
		}
	}
	// Register rollback BEFORE setup. It uses an independent timeout after Ctrl+C.
	owned.add(func() error {
		err := windowsnet.Cleanup(nc)
		if err != nil {
			canRetain = false
			if errors.Is(err, windowsnet.ErrDNSRestoreUnconfirmed) {
				return fault("dns_restore_unconfirmed", false)
			}
		}
		return err
	})
	report("network_setup", "Configuring routes and tunnel DNS")
	setupCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	timing, err := windowsnet.Configure(setupCtx, nc)
	if err != nil {
		if ctx.Err() != nil {
			return nil, context.Canceled
		}
		if errors.Is(err, windowsnet.ErrDNSRestoreUnconfirmed) {
			return nil, fault("dns_restore_unconfirmed", false)
		}
		if strings.Contains(err.Error(), "effective NRPT policy") {
			// The session rule was installed but Windows does not apply it,
			// for example because another source of NRPT policy took over.
			return nil, fault("conflicting_dns_policy", false)
		}
		if strings.Contains(err.Error(), windowsnet.ErrTunnelNameTaken.Error()) {
			return nil, fault("adapter_name_in_use", false)
		}
		return nil, fault("network_setup_failed", false)
	}
	report("network_setup_timing", fmt.Sprintf("Windows setup: interface %d ms, addresses %d ms, DNS %d ms, routes %d ms, NRPT %d ms, cache %d ms", timing.InterfaceMs, timing.AddressesMs, timing.DNSMs, timing.RoutesMs, timing.NRPTMs, timing.CacheMs))
	p.wintunGUID = guid
	if adapter != nil {
		p.wintun.setLive(adapter)
		owned.add(func() error {
			p.wintun.setLive(nil)
			return nil
		})
	}
	return owned, nil
}

func (p *windowsPlatform) replaceGuard(next *killswitch.Guard, report func(string, string)) {
	previous := p.guard
	p.guard = next
	if previous.Detach() != nil {
		reportDetachFailure(report)
	}
}

func requestedWintunGUID(name string) (windows.GUID, error) {
	stale, err := windowsnet.ReclaimStaleTunnel(name)
	if err != nil {
		return windows.GUID{}, fault("adapter_name_in_use", false)
	}
	if stale != nil {
		return *stale, nil
	}
	guid, err := windows.GenerateGUID()
	if err != nil {
		return windows.GUID{}, fault("adapter_create_failed", false)
	}
	return guid, nil
}
