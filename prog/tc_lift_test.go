// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"sync"
	"testing"
)

// TestTCLiftReadOnly checks that LiftTCTree does not modify the source program,
// in particular the resource bookkeeping of resources linked inside of kind options
// (corpus programs are lifted concurrently by several fuzzer goroutines; run with -race).
func TestTCLiftReadOnly(t *testing.T) {
	target, rs, _ := initTCTest(t)
	d := target.tcDesc()
	var p *Prog
	var linked []*ResultArg
	for i := 0; i < 1000 && len(linked) == 0; i++ {
		tree := target.GenerateTCTree(rs, 0)
		var err error
		p, err = target.LowerTCTree(rs, tree)
		if err != nil {
			t.Fatal(err)
		}
		sock := p.Calls[0].Ret
		for _, c := range p.Calls {
			m := d.parseTCMsg(c)
			if m == nil {
				continue
			}
			ForeachSubArg(m.attrs, func(arg Arg, _ *ArgCtx) {
				res, ok := arg.(*ResultArg)
				if !ok || res.Res != nil || res.Dir() == DirOut {
					return
				}
				// Link the resource like a stock mutation would (types don't matter here).
				res.Res = sock
				if sock.uses == nil {
					sock.uses = make(map[*ResultArg]bool)
				}
				sock.uses[res] = true
				linked = append(linked, res)
			})
		}
	}
	if len(linked) == 0 {
		t.Skip("no resources inside of tree options")
	}
	before := string(p.Serialize())
	uses := len(p.Calls[0].Ret.uses)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				l := LiftTCTree(p)
				if l.Tree.Empty() {
					t.Errorf("lifted empty tree")
				}
				if err := l.Tree.Validate(); err != nil {
					t.Errorf("lifted invalid tree: %v", err)
				}
			}
		}()
	}
	wg.Wait()
	if after := string(p.Serialize()); after != before {
		t.Fatalf("source program changed:\n%v\nvs\n%v", before, after)
	}
	if got := len(p.Calls[0].Ret.uses); got != uses {
		t.Fatalf("source resource uses changed: %v -> %v", uses, got)
	}
	for _, res := range linked {
		if res.Res == nil || !p.Calls[0].Ret.uses[res] {
			t.Fatalf("source resource link was dropped")
		}
	}
}
