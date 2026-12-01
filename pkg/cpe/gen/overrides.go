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
// measurement says is wrong, with the evidence that justified it.
type Override struct {
	Product string `json:"product"`
	Vendor  string `json:"vendor"`
	Reason  string `json:"reason"`
}

// Overrides is the curated layer over the distilled table.
//
// The gates in distill.go are mechanical: part, deprecation and target_sw are
// read off the record. A vendor that survives all three and still names the
// wrong software has to be named by hand, and this is the one place that
// judgment lives, so it cannot leak into the distiller and become folklore.
// Every entry carries a reason naming what the vendor actually is and the
// measurement behind it; a reasonless entry fails the tests.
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

// applyOverrides removes the denied pairs from table, returning how many were
// actually removed and the "product/vendor" labels of entries that matched
// nothing.
//
// An entry that matches nothing is reported rather than ignored: NVD reshapes
// its dictionary between refreshes, and a denial for a pair that no longer
// exists is indistinguishable from a live one until something says so.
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
		// An empty vendor set resolves to nothing but still costs a table
		// entry and would serialise as an empty array.
		if len(vendors) == 0 {
			delete(table, o.Product)
		}
	}
	slices.Sort(unmatched)
	return dropped, unmatched
}
