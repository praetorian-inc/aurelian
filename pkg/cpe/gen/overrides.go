package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
)

//go:embed overrides.json
var overridesJSON []byte

// Override names one (product, vendor) pair the mechanical gates keep but
// measurement says is wrong.
type Override struct {
	Product string `json:"product"`
	Vendor  string `json:"vendor"`
	Reason  string `json:"reason"`
}

// Overrides is the curated layer over the distilled table: the one place
// judgment lives, so it cannot leak into the mechanical gates and become
// folklore. A reasonless entry fails the tests.
type Overrides struct {
	Deny []Override `json:"deny"`
}

func loadOverrides() (Overrides, error) {
	var ov Overrides
	if err := json.Unmarshal(overridesJSON, &ov); err != nil {
		return Overrides{}, fmt.Errorf("parse overrides.json: %w", err)
	}
	return ov, nil
}

// applyOverrides removes the denied pairs, returning how many were removed and
// the "product/vendor" labels that matched nothing. Unmatched entries are
// reported because NVD reshapes its dictionary between refreshes, and a dead
// denial otherwise looks exactly like a live one.
func applyOverrides(table Table, ov Overrides) (dropped int, unmatched []string) {
	for _, o := range ov.Deny {
		vendors, ok := table[o.Product]
		if !ok {
			unmatched = append(unmatched, o.Product+"/"+o.Vendor)
			continue
		}
		if _, ok := vendors[o.Vendor]; !ok {
			unmatched = append(unmatched, o.Product+"/"+o.Vendor)
			continue
		}
		delete(vendors, o.Vendor)
		dropped++
		// An empty vendor set resolves to nothing but still serialises.
		if len(vendors) == 0 {
			delete(table, o.Product)
		}
	}
	slices.Sort(unmatched)
	return dropped, unmatched
}
