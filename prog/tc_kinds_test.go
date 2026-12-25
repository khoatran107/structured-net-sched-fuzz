// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"math/rand"
	"sort"
	"testing"
)

// TestTCQdiscKindDistribution samples random trees, logs the qdisc kind distribution
// (run with -v) and checks that every supported kind is generated and survives
// lowering and lifting.
func TestTCQdiscKindDistribution(t *testing.T) {
	target, rs, _ := initTCTest(t)
	r := newRand(target, rs)
	trees := 10000
	if testing.Short() {
		trees = 2000
	}
	counts := make(map[string]int)
	lowered := make(map[string]int)
	total := 0
	for i := 0; i < trees; i++ {
		tree := r.generateTCTree(0)
		for _, n := range tree.Nodes() {
			if n.Role == TCQdisc {
				counts[n.Kind]++
				total++
			}
		}
		p, err := target.LowerTCTree(rand.NewSource(r.Int63()), tree)
		if err != nil {
			t.Fatal(err)
		}
		if lt := LiftTCTree(p).Tree; lt != nil {
			for _, n := range lt.Nodes() {
				if n.Role == TCQdisc {
					lowered[n.Kind]++
				}
			}
		}
	}
	var kinds []string
	for _, def := range tcQdiscDefs {
		if target.tcDesc().qdiscDef(def.Kind) != nil {
			kinds = append(kinds, def.Kind)
		}
	}
	sort.Slice(kinds, func(i, j int) bool { return counts[kinds[i]] > counts[kinds[j]] })
	for _, kind := range kinds {
		t.Logf("%-16v %6v (%5.2f%%) lowered+lifted %6v", kind, counts[kind],
			100*float64(counts[kind])/float64(total), lowered[kind])
	}
	for _, def := range tcQdiscDefs {
		if target.tcDesc().qdiscDef(def.Kind) == nil {
			t.Logf("kind %v is not supported by the descriptions", def.Kind)
			continue
		}
		// Multiqueue kinds are never generated for lo (the default device).
		if counts[def.Kind] == 0 && !def.MultiQueue {
			t.Errorf("qdisc kind %v was never generated in %v trees", def.Kind, trees)
		}
		if lowered[def.Kind] != counts[def.Kind] {
			t.Errorf("qdisc kind %v: generated %v, lifted back %v",
				def.Kind, counts[def.Kind], lowered[def.Kind])
		}
	}
}
