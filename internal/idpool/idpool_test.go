package idpool

import (
	"testing"

	"github.com/jessonzzz/ldapctl/internal/config"
)

func TestNextReturnsLowestFree(t *testing.T) {
	r := config.IDRange{Min: 1050, Max: 1052}

	got, err := Next(r, []int{1050})
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if got != 1051 {
		t.Fatalf("Next() = %d, want 1051", got)
	}
}

func TestNextSkipsExtraReservations(t *testing.T) {
	r := config.IDRange{Min: 1050, Max: 1052}

	got, err := Next(r, nil, 1050, 1051)
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if got != 1052 {
		t.Fatalf("Next() = %d, want 1052", got)
	}
}

func TestNextFailsWhenRangeIsFull(t *testing.T) {
	r := config.IDRange{Min: 1050, Max: 1051}

	if _, err := Next(r, []int{1050, 1051}); err == nil {
		t.Fatal("Next() accepted a full range")
	}
}

func TestFree(t *testing.T) {
	if err := Free(nil, 1055); err != nil {
		t.Errorf("Free rejected an unused id: %v", err)
	}
	if err := Free(nil, 0); err == nil {
		t.Error("Free accepted id 0")
	}
	if err := Free([]int{1055}, 1055); err == nil {
		t.Error("Free accepted an id that is already assigned")
	}
}

func TestFreeAllowsIdsOutsideThePool(t *testing.T) {
	// Explicit ids are an operator decision, the pool only drives allocation.
	if err := Free([]int{1050}, 150); err != nil {
		t.Errorf("Free rejected an explicit id outside the pool: %v", err)
	}
}
