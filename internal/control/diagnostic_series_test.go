package control

import (
	"testing"
	"time"
)

func TestDiagnosticSeriesLastDeadline(t *testing.T) {
	for _, tc := range []struct {
		name   string
		at     time.Duration
		accept bool
	}{
		{"immediate", 300 * time.Second, true},
		{"before_deadline", 305*time.Second - time.Nanosecond, true},
		{"at_deadline", 305 * time.Second, false},
		{"after_wake", 360 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := dnsSeries{Start: time.Unix(100, 0)}
			for i := 0; i < seriesSlots; i++ {
				now := s.Start.Add(time.Duration(i) * slotSpacing)
				index, ok := s.next(now)
				if !ok || index != i {
					t.Fatalf("expected slot %d", i)
				}
				if i < seriesSlots-1 && !s.accept(i, now, "address") {
					t.Fatal("first response rejected")
				}
			}
			if !s.Finished.IsZero() {
				t.Fatal("finished before final response")
			}
			now := s.Start.Add(tc.at)
			if got := s.accept(seriesSlots-1, now, "address"); got != tc.accept {
				t.Fatalf("accepted=%v", got)
			}
			if s.Finished.Sub(s.Start) != tc.at {
				t.Fatalf("ended at %v", s.Finished)
			}
			s.next(now.Add(time.Minute))
			if !s.Finished.Equal(now) {
				t.Fatal("poll changed terminal time")
			}
		})
	}
}

func TestDiagnosticSeriesSlots(t *testing.T) {
	s := dnsSeries{Start: time.Unix(0, 0)}
	for i := range s.Slots {
		now := s.Start.Add(time.Duration(i) * slotSpacing)
		index, ok := s.next(now)
		if !ok || index != i || !s.accept(i, now, "address") || s.accept(i, now, "timeout") {
			t.Fatalf("slot %d first result: %+v", i, s.Slots[i])
		}
	}
	if s.deadline(15).Sub(s.Start) != 305*time.Second {
		t.Fatal("final lookup lost its own deadline")
	}
}

func TestDiagnosticSeriesSleepAndLateReply(t *testing.T) {
	s := dnsSeries{Start: time.Unix(0, 0)}
	s.next(s.Start)
	now := s.Start.Add(300 * time.Second)
	if index, ok := s.next(now); !ok || index != 15 {
		t.Fatal(index, ok)
	}
	if s.accept(0, now, "address") || !s.Slots[0].Late {
		t.Fatal(s.Slots[0])
	}
	for _, slot := range s.Slots[:15] {
		if slot.Outcome != "missed" {
			t.Fatal(slot)
		}
	}
	if _, ok := s.next(now); ok {
		t.Fatal("duplicate issue")
	}
}
