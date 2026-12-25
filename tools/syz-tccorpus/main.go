// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// syz-tccorpus prints statistics about TC trees (prog/tc_tree.go) in a corpus database:
// how many programs contain a lifted TC tree, tree sizes, timeline lengths and
// the qdisc/class/filter/action kinds used.
//
// Usage:
//
//	syz-tccorpus [-v] workdir/corpus.db
//
// The database is only read; copy it first if the manager is running.
package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/google/syzkaller/pkg/db"
	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

func main() {
	var (
		flagOS   = flag.String("os", "linux", "target OS")
		flagArch = flag.String("arch", "amd64", "target arch")
		flagV    = flag.Bool("v", false, "print kind histograms")
	)
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "usage: syz-tccorpus [flags] corpus.db\n")
		flag.PrintDefaults()
		os.Exit(1)
	}
	target, err := prog.GetTarget(*flagOS, *flagArch)
	if err != nil {
		fail(err)
	}
	corpus, err := db.Open(flag.Arg(0), false)
	if err != nil {
		fail(err)
	}
	var (
		total, broken, withTree         int
		nodes, filters, actions, tl, nc int
		maxNodes, maxTL                 int
		kinds                           = make(map[string]int)
		calls                           = make(map[string]int)
	)
	for _, rec := range corpus.Records {
		p, err := target.Deserialize(rec.Val, prog.NonStrict)
		if err != nil {
			broken++
			continue
		}
		total++
		nc += len(p.Calls)
		l := prog.LiftTCTree(p)
		for _, idx := range l.Timeline {
			calls[p.Calls[idx].Meta.Name]++
		}
		if l.Tree.Empty() {
			continue
		}
		withTree++
		n := l.Tree.Nodes()
		explicit := 0
		for _, node := range n {
			if !node.Implicit {
				explicit++
				role := "qdisc"
				if node.Role == prog.TCClass {
					role = "class"
				}
				kinds[role+":"+node.Kind]++
			}
		}
		nodes += explicit
		maxNodes = max(maxNodes, explicit)
		for _, f := range l.Tree.Filters() {
			filters++
			kinds["filter:"+f.Kind]++
			for _, a := range f.Actions {
				actions++
				kinds["action:"+a.Kind]++
			}
		}
		tl += len(l.Timeline)
		maxTL = max(maxTL, len(l.Timeline))
	}
	fmt.Printf("programs: %v (broken %v), avg calls %.1f\n", total, broken, ratio(nc, total))
	fmt.Printf("with TC tree: %v (%.1f%%)\n", withTree, 100*ratio(withTree, total))
	fmt.Printf("per tree: avg qdiscs+classes %.1f (max %v), filters %.1f, actions %.1f\n",
		ratio(nodes, withTree), maxNodes, ratio(filters, withTree), ratio(actions, withTree))
	fmt.Printf("timeline calls per tree program: avg %.1f (max %v)\n", ratio(tl, withTree), maxTL)
	if *flagV {
		fmt.Printf("\ntree element kinds (programs x elements):\n")
		printHist(kinds)
		fmt.Printf("\ntimeline calls:\n")
		printHist(calls)
	}
}

func printHist(m map[string]int) {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	var lines []string
	for _, k := range keys {
		lines = append(lines, fmt.Sprintf("  %-32v %v", k, m[k]))
	}
	fmt.Println(strings.Join(lines, "\n"))
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
