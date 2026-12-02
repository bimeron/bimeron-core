package control

import "time"

// A series is advanced by the job owner under its lock. Each slot describes
// the first lookup only. Issuing a slot never extends its absolute deadline.
const (
	seriesSlots = 16
	slotSpacing = 20 * time.Second
	slotTimeout = 5 * time.Second
)

type dnsSlot struct {
	Issued  bool
	Outcome string
	Late    bool
}

type dnsSeries struct {
	Start    time.Time
	Slots    [seriesSlots]dnsSlot
	Finished time.Time
}

func (s *dnsSeries) deadline(index int) time.Time {
	return s.Start.Add(time.Duration(index)*slotSpacing + slotTimeout)
}

// next issues at most one slot. A suspended machine cannot catch up by
// probing expired names when it wakes.
func (s *dnsSeries) next(now time.Time) (int, bool) {
	if !s.Finished.IsZero() {
		return 0, false
	}
	for i := range s.Slots {
		slot := &s.Slots[i]
		deadline := s.deadline(i)
		if !now.Before(deadline) && slot.Outcome == "" {
			slot.Outcome = "missed"
		}
		if slot.Outcome != "" || slot.Issued {
			continue
		}
		if now.Before(deadline.Add(-slotTimeout)) {
			break
		}
		slot.Issued = true
		return i, true
	}
	s.finishIfComplete(now)
	return 0, false
}

func (s *dnsSeries) finishIfComplete(now time.Time) {
	if !s.Finished.IsZero() {
		return
	}
	for _, slot := range s.Slots {
		if slot.Outcome == "" {
			return
		}
	}
	s.Finished = now
}

func (s *dnsSeries) accept(index int, now time.Time, outcome string) bool {
	if index < 0 || index >= len(s.Slots) {
		return false
	}
	switch outcome {
	case "address", "nodata", "nxdomain", "timeout", "error", "missed":
	default:
		return false
	}
	slot := &s.Slots[index]
	if !slot.Issued || now.Before(s.deadline(index).Add(-slotTimeout)) {
		return false
	}
	if !now.Before(s.deadline(index)) {
		if slot.Outcome == "" {
			slot.Outcome = "missed"
		}
		if slot.Outcome == "missed" {
			slot.Late = true
		}
		s.finishIfComplete(now)
		return false
	}
	if slot.Outcome != "" {
		return false
	}
	slot.Outcome = outcome
	s.finishIfComplete(now)
	return true
}
