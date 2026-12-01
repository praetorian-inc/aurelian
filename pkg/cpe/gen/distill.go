package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Table accumulates product -> set(vendor) across feed chunks, unioned from
// the CPE dictionary and the CVE corpus (see HarvestCVEChunk).
//
// Versions are not recorded. NVD attaches CVEs to version ranges, so a
// dictionary version set can neither confirm nor exclude an observed version,
// and ResolveVendors no longer takes one.
type Table = map[string]map[string]struct{}

// record notes that `product` is published under `vendor`.
func record(into Table, product, vendor string) {
	vendors, ok := into[product]
	if !ok {
		vendors = map[string]struct{}{}
		into[product] = vendors
	}
	vendors[vendor] = struct{}{}
}

// maxDeprecationDepth bounds the deprecatedBy walk. NVD's longest observed
// chain is igor_sysoev -> nginx -> f5 (two hops); the bound only has to stop a
// cycle or a pathological chain, not to be tight.
const maxDeprecationDepth = 16

type nvdChunk struct {
	Products []struct {
		CPE struct {
			CPEName      string `json:"cpeName"`
			Deprecated   bool   `json:"deprecated"`
			DeprecatedBy []struct {
				CPEName string `json:"cpeName"`
			} `json:"deprecatedBy"`
		} `json:"cpe"`
	} `json:"products"`
}

// DeprecationRecord is one dictionary name's deprecation status and the names
// that superseded it.
type DeprecationRecord struct {
	Deprecated bool
	Successors []string
}

// DeprecationIndex maps a CPE name to its deprecation record, across the whole
// feed rather than one chunk.
type DeprecationIndex = map[string]DeprecationRecord

// IndexChunk records one chunk's deprecation edges into idx. The generator runs
// this over every chunk before distilling, because a rename chain spans chunks:
// igor_sysoev:nginx sits in chunk 1 while the nginx:nginx records it points at
// span chunks 1-8, and nginx:nginx has no live record anywhere. Resolving
// against one chunk alone stops early and records a deprecated vendor as live.
func IndexChunk(body []byte, idx DeprecationIndex) error {
	var chunk nvdChunk
	if err := json.Unmarshal(body, &chunk); err != nil {
		return fmt.Errorf("parse cpe chunk: %w", err)
	}
	for _, p := range chunk.Products {
		idx[p.CPE.CPEName] = DeprecationRecord{
			Deprecated: p.CPE.Deprecated,
			Successors: successorsOf(p.CPE.DeprecatedBy),
		}
	}
	return nil
}

// DistillChunk parses one NVD CPE dictionary chunk (or one /cpes/2.0 REST
// response — they share a schema) and accumulates its live application entries
// into `into` as product -> set(vendor), resolving deprecations against that
// chunk alone.
//
// Deprecated records are not merely dropped. NVD records the rename chain in
// `deprecatedBy`, so a deprecated record contributes its *successor's* vendor
// and version under its own product key: a lookup on the old product name still
// resolves to the current vendor. The walk is transitive (igor_sysoev -> nginx
// -> f5) and bounded against cycles.
//
// Only `part == "a"` entries are kept; operating systems and hardware are out
// of scope for this design.
//
// Use DistillChunkWithIndex when the chain may leave the chunk, which it does
// in the real feed.
func DistillChunk(body []byte, into Table) error {
	return DistillChunkWithIndex(body, into, nil)
}

// DistillChunkWithIndex is DistillChunk with deprecation chains resolved
// against idx — an index of the whole feed, built by IndexChunk — falling back
// to this chunk's own records for names idx does not carry.
func DistillChunkWithIndex(body []byte, into Table, idx DeprecationIndex) error {
	var chunk nvdChunk
	if err := json.Unmarshal(body, &chunk); err != nil {
		return fmt.Errorf("parse cpe chunk: %w", err)
	}

	local := make(DeprecationIndex, len(chunk.Products))
	for _, p := range chunk.Products {
		local[p.CPE.CPEName] = DeprecationRecord{
			Deprecated: p.CPE.Deprecated,
			Successors: successorsOf(p.CPE.DeprecatedBy),
		}
	}

	lookup := func(name string) (DeprecationRecord, bool) {
		if idx != nil {
			if rec, ok := idx[name]; ok {
				return rec, true
			}
		}
		rec, ok := local[name]
		return rec, ok
	}

	// resolve walks to the live terminal names a deprecated record stands for.
	// A successor the index does not carry is treated as live: there is no
	// evidence against it, and the feed's own live record will confirm it.
	var resolve func(name string, depth int, seen map[string]bool) []string
	resolve = func(name string, depth int, seen map[string]bool) []string {
		if depth > maxDeprecationDepth || seen[name] {
			return nil
		}
		seen[name] = true
		rec, ok := lookup(name)
		if !ok || !rec.Deprecated {
			return []string{name}
		}
		var out []string
		for _, s := range rec.Successors {
			out = append(out, resolve(s, depth+1, seen)...)
		}
		return out
	}

	for _, p := range chunk.Products {
		// Both ends are gated: this records the original's product under the
		// resolved name's vendor, so a hosted record on either side would put
		// a host application's vendor under a standalone product.
		ref, ok := parseCPE(p.CPE.CPEName)
		if !ok || hostedElsewhere(ref.TargetSW) {
			continue
		}

		names := []string{p.CPE.CPEName}
		if p.CPE.Deprecated {
			names = resolve(p.CPE.CPEName, 0, map[string]bool{})
		}

		for _, name := range names {
			live, ok := parseCPE(name)
			if !ok || hostedElsewhere(live.TargetSW) {
				continue
			}
			record(into, ref.Product, live.Vendor)
		}
	}
	return nil
}

func successorsOf(by []struct {
	CPEName string `json:"cpeName"`
}) []string {
	out := make([]string, 0, len(by))
	for _, d := range by {
		if d.CPEName != "" {
			out = append(out, d.CPEName)
		}
	}
	return out
}

// cpeRef holds the fields this generator reads, as unescaped literals: NVD
// publishes `notepad\+\+` and the table keys on `notepad++`, because callers
// spell a product the plain way and assemble re-escapes on the way out.
type cpeRef struct {
	Vendor   string
	Product  string
	Version  string
	TargetSW string
}

// parseCPE returns the fields of a well-formed 13-component CPE 2.3
// application entry. Anything else is rejected rather than partially read: a
// long name would otherwise yield the wrong component as target_sw.
func parseCPE(name string) (cpeRef, bool) {
	c := splitEscaped(name)
	if len(c) != 13 || c[0] != "cpe" || c[1] != "2.3" || c[2] != "a" {
		return cpeRef{}, false
	}
	return cpeRef{
		Vendor:   unquote(c[3]),
		Product:  unquote(c[4]),
		Version:  unquote(c[5]),
		TargetSW: unquote(c[10]),
	}, true
}

// hostedElsewhere reports whether target_sw names a host application — the
// record describes software running inside it, which a managed cloud service
// never is. It is what keeps the VS Code Python extension and the Jenkins
// Kubernetes plugin out of the table; no version rule can, since their CVE
// criteria carry a wildcard version.
//
// `*` (ANY) and `-` (NA) name no host and are kept. Anything else, including
// the empty string, is treated as hosted.
func hostedElsewhere(targetSW string) bool {
	return targetSW != "*" && targetSW != "-"
}

// unquote removes CPE 2.3 formatted-string backslash escaping, turning
// `notepad\+\+` into `notepad++`. A trailing lone backslash is dropped.
func unquote(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	escaped := false
	for _, r := range s {
		if escaped {
			b.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// splitEscaped splits on ':' but not on a ':' preceded by an odd number of
// backslashes — CPE 2.3 escapes literal colons that way.
func splitEscaped(s string) []string {
	var out []string
	var b strings.Builder
	escaped := false
	for _, r := range s {
		switch {
		case escaped:
			b.WriteRune(r)
			escaped = false
		case r == '\\':
			b.WriteRune(r)
			escaped = true
		case r == ':':
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteRune(r)
		}
	}
	out = append(out, b.String())
	return out
}
