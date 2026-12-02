package control

import (
	"testing"
	"time"
)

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
