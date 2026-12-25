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
	vethTrees, vethRoots, mqRoots := 0, 0, 0
	for i := 0; i < trees; i++ {
		tree := r.generateTCTree(0)
		for _, n := range tree.Nodes() {
			if n.Role == TCQdisc {
				counts[n.Kind]++
				total++
				if tcQdiscDefOf(n.Kind).MultiQueue && tree.Dev != TCDevVeth {
					t.Fatalf("multiqueue qdisc %v on %v", n.Kind, tree.Dev)
				}
			}
		}
		if tree.Dev == TCDevVeth {
			vethTrees++
			if tree.Root != nil {
				vethRoots++
				if tcQdiscDefOf(tree.Root.Kind).MultiQueue {
					mqRoots++
				}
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
		mq := ""
		if tcQdiscDefOf(kind).MultiQueue {
			mq = " (multiqueue)"
		}
		t.Logf("%-16v %6v (%5.2f%%) lowered+lifted %6v%v", kind, counts[kind],
			100*float64(counts[kind])/float64(total), lowered[kind], mq)
	}
	mqShare := 100 * float64(mqRoots) / float64(max(vethRoots, 1))
	t.Logf("tc_veth0 trees: %v/%v (%.1f%%), multiqueue roots of tc_veth0 trees: %v/%v (%.1f%%)",
		vethTrees, trees, 100*float64(vethTrees)/float64(trees), mqRoots, vethRoots, mqShare)
	if vethTrees < trees/3 || vethTrees > trees*6/10 {
		t.Errorf("bad share of tc_veth0 trees: %v/%v", vethTrees, trees)
	}
	if mqShare < 20 || mqShare > 40 {
		t.Errorf("bad share of multiqueue roots on tc_veth0: %.1f%%", mqShare)
	}
	for _, def := range tcQdiscDefs {
		if target.tcDesc().qdiscDef(def.Kind) == nil {
			t.Logf("kind %v is not supported by the descriptions", def.Kind)
			continue
		}
		if counts[def.Kind] == 0 {
			t.Errorf("qdisc kind %v was never generated in %v trees", def.Kind, trees)
		}
		if lowered[def.Kind] != counts[def.Kind] {
			t.Errorf("qdisc kind %v: generated %v, lifted back %v",
				def.Kind, counts[def.Kind], lowered[def.Kind])
		}
	}
}
