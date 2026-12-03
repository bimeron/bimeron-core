package xrayengine

import (
	"cmp"
	"context"
	"math"
	"math/rand/v2"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type costRule struct {
	Match   string
	Regexp  bool
	Value   float64
	pattern *regexp.Regexp
}

var weightNumber = regexp.MustCompile(`[0-9]+(?:\.[0-9]+)?`)

func (b balancer) cost(tag string) float64 {
	for _, rule := range b.Strategy.Settings.Costs {
		match := rule.Match
		if rule.pattern != nil {
			match = rule.pattern.FindString(tag)
		} else if !strings.Contains(tag, match) {
			continue
		}
		if match == "" {
			continue
		}
		if rule.Value > 0 {
			return rule.Value
		}
		if v, err := strconv.ParseFloat(weightNumber.FindString(match), 64); err == nil {
			return v
		}
		break
	}
	return 1
}

type probeSample struct {
	when  time.Time
	delay time.Duration
}
type candidate struct {
	outbound                   *outbound
	average, weightedDeviation time.Duration
	total, failed              int
}

func (r *runner) choose(tag string) *outbound {
	r.healthMu.RLock()
	defer r.healthMu.RUnlock()
	for _, b := range r.profile.Routing.Balancers {
		if b.Tag != tag {
			continue
		}
		var candidates []candidate
		expiry := time.Now().Add(-2 * r.profile.interval * time.Duration(r.profile.BurstObservatory.PingConfig.Sampling))
		for name, samples := range r.health {
			if !selected(b.Selector, name) {
				continue
			}
			c := candidate{outbound: r.tags[name]}
			var delays []time.Duration
			for _, s := range samples {
				if s.when.Before(expiry) {
					continue
				}
				c.total++
				if s.delay <= 0 {
					c.failed++
					continue
				}
				delays = append(delays, s.delay)
				c.average += s.delay
			}
			if len(delays) == 0 {
				continue
			}
			c.average /= time.Duration(len(delays))
			if b.rtt != 0 && c.average.Milliseconds() >= b.rtt.Milliseconds() {
				continue
			}
			deviation := float64(c.average / 2)
			if len(delays) > 1 {
				var squares float64
				for _, d := range delays {
					delta := float64(d - c.average)
					squares += delta * delta
				}
				deviation = math.Sqrt(squares / float64(len(delays)))
			}
			c.weightedDeviation = time.Duration(deviation * math.Sqrt(b.cost(name)))
			candidates = append(candidates, c)
		}
		slices.SortFunc(candidates, func(a, b candidate) int {
			if a.weightedDeviation != b.weightedDeviation {
				return cmp.Compare(a.weightedDeviation, b.weightedDeviation)
			}
			if a.average != b.average {
				return cmp.Compare(a.average, b.average)
			}
			if a.failed != b.failed {
				return cmp.Compare(a.failed, b.failed)
			}
			if a.total != b.total {
				return cmp.Compare(b.total, a.total)
			}
			return strings.Compare(a.outbound.Tag, b.outbound.Tag)
		})
		count := b.qualified(candidates)
		if count == 0 {
			return r.tags[b.FallbackTag]
		}
		return candidates[rand.IntN(count)].outbound
	}
	return nil
}

func (b balancer) qualified(c []candidate) int {
	expected := b.Strategy.Settings.Expected
	if expected >= len(c) {
		return len(c)
	}
	minimum := max(1, expected)
	if len(b.baselines) == 0 {
		return minimum
	}
	count := 0
	for _, limit := range b.baselines {
		for count < len(c) && c[count].weightedDeviation < limit {
			count++
		}
		if count >= minimum {
			break
		}
	}
	return max(count, expected)
}

func (r *runner) startObservatory(ctx context.Context) {
	r.done.Go(func() { r.observe(ctx) })
	r.done.Go(func() {
		p := r.profile
		rounds := p.BurstObservatory.PingConfig.Sampling
		period := p.interval * time.Duration(rounds)
		ticker := time.NewTicker(period)
		defer ticker.Stop()
		var windows sync.WaitGroup
		defer windows.Wait()
		for {
			windows.Go(func() { r.probeWindow(ctx, period, rounds) })
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})
}

func (r *runner) observe(ctx context.Context) { r.probeWindow(ctx, 0, 1) }

func (r *runner) probeWindow(ctx context.Context, period time.Duration, rounds int) {
	p := r.profile.BurstObservatory
	var probes sync.WaitGroup
	for tag, o := range r.tags {
		if o.connect == nil || !selected(p.SubjectSelector, tag) {
			continue
		}
		for range rounds {
			probes.Go(func() {
				if period > 0 {
					timer := time.NewTimer(rand.N(period))
					defer timer.Stop()
					select {
					case <-ctx.Done():
						return
					case <-timer.C:
					}
				}
				transport := &http.Transport{DialContext: o.connect, ForceAttemptHTTP2: true, DisableKeepAlives: true, TLSClientConfig: r.probeTLS.Clone()}
				defer transport.CloseIdleConnections()
				request, err := http.NewRequestWithContext(ctx, http.MethodHead, p.PingConfig.Destination, nil)
				if err != nil {
					return
				}
				started := time.Now()
				response, err := httpClient(transport, r.profile.timeout).Do(request)
				delay := time.Duration(0)
				if err == nil {
					_ = response.Body.Close()
					delay = time.Since(started)
				}
				if ctx.Err() != nil {
					return
				}
				r.healthMu.Lock()
				samples := append(r.health[tag], probeSample{time.Now(), delay})
				keep := p.PingConfig.Sampling
				if len(samples) > keep {
					samples = samples[len(samples)-keep:]
				}
				r.health[tag] = samples
				r.healthMu.Unlock()
			})
		}
	}
	probes.Wait()
}
