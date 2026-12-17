// Package idpool hands out numeric ids inside a configured interval.
package idpool

import (
	"fmt"

	"github.com/jessonzzz/ldapctl/internal/config"
)

// Next returns the lowest id inside r that appears in neither used nor taken.
func Next(r config.IDRange, used []int, taken ...int) (int, error) {
	busy := make(map[int]struct{}, len(used)+len(taken))
	for _, id := range used {
		busy[id] = struct{}{}
	}
	for _, id := range taken {
		busy[id] = struct{}{}
	}
	for id := r.Min; id <= r.Max; id++ {
		if _, ok := busy[id]; !ok {
			return id, nil
		}
		if id == r.Max {
			break
		}
	}
	return 0, fmt.Errorf("no free id in %d-%d", r.Min, r.Max)
}

// Free reports whether an explicitly requested id can be assigned.
// Explicit ids may sit outside the pool; the pool only governs allocation.
func Free(used []int, id int) error {
	if id <= 0 {
		return fmt.Errorf("id %d is not a positive number", id)
	}
	for _, u := range used {
		if u == id {
			return fmt.Errorf("id %d is already assigned", id)
		}
	}
	return nil
}
