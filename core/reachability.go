package core

import (
	"context"
	"time"

	"bimeron/internal/vpn"
	"bimeron/internal/wireguard"
)

var defaultExternalProbeURLs = []string{
	"https://connectivitycheck.gstatic.com/generate_204",
	"https://cp.cloudflare.com/generate_204",
}

type reachabilityWindow struct {
	deliveries func() uint64
	previous   uint64
	disabled   bool
	urls       []string
	probe      func(context.Context, string) (bool, bool)
	publish    func(string)
	result     <-chan string
	next       time.Time
	delay      time.Duration
}

func newReachabilityWindow(c SessionConfig, h *vpn.Handler) reachabilityWindow {
	w := reachabilityWindow{deliveries: h.ProxyDeliveries, publish: c.reachability, disabled: c.externalProbeURLs != nil && len(c.externalProbeURLs) == 0}
	if w.publish == nil {
		w.publish = func(string) {}
	}
	if w.disabled {
		w.publish("disabled")
		return w
	}
	w.urls = c.externalProbeURLs
	if w.urls == nil {
		w.urls = defaultExternalProbeURLs
	}
	if c.xrayConfig != nil {
		x, ok := h.TCP.(*xrayTransport)
		if !ok || !x.CanProbeHostname() {
			return w
		}
	}
	wg, _ := h.TCP.(*wireguard.Client)
	w.probe = func(ctx context.Context, url string) (bool, bool) { return probeHTTPS(ctx, h.TCP, wg, url) }
	return w
}

func (w *reachabilityWindow) step(ctx context.Context, now time.Time) {
	if w.disabled || w.result != nil {
		return
	}
	count := w.deliveries()
	if count != w.previous {
		w.finish(now, "confirmed")
		return
	}
	if w.probe == nil || len(w.urls) == 0 || now.Before(w.next) {
		return
	}
	result := make(chan string, 1)
	w.result = result
	go func() {
		batch, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		deadline, _ := batch.Deadline()
		outcome := ""
		for i, url := range w.urls {
			if batch.Err() != nil {
				break
			}
			if w.deliveries() != count {
				result <- "confirmed"
				return
			}
			attempt, stop := context.WithTimeout(batch, time.Until(deadline)/time.Duration(len(w.urls)-i))
			attempted, ok := w.probe(attempt, url)
			ok = ok && attempted && attempt.Err() == nil
			if attempted {
				outcome = "unconfirmed"
			}
			stop()
			if ok {
				result <- "confirmed"
				return
			}
		}
		result <- outcome
	}()
}

func (w *reachabilityWindow) finish(now time.Time, outcome string) {
	w.result = nil
	count := w.deliveries()
	if outcome == "confirmed" || count != w.previous {
		w.previous = count
		w.delay = 0
		w.next = time.Time{}
		w.publish("confirmed")
		return
	}
	if outcome == "" {
		w.publish("")
		return
	}
	if w.delay == 0 {
		w.delay = 30 * time.Second
	}
	w.delay = min(2*w.delay, 8*time.Minute)
	w.next = now.Add(w.delay)
	w.publish("unconfirmed")
}
