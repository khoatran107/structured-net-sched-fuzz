// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// syz-tcseed builds a seed corpus of TC tree programs from the kernel's tc selftests
// (tools/testing/selftests/tc-testing, "tdc"). See README.md for the whole pipeline.
//
// Usage:
//
//	syz-tcseed build -log capture.log -out DIR [-combos 200] [-seed 1]
//	    decodes the rtnetlink messages captured by capture/nlshim.c while running the
//	    tdc tests (capture/gen_capture.py), assembles TC trees, lowers them with
//	    LowerTCTree and writes DIR/seeds.db (corpus database), DIR/progs/*.syz,
//	    DIR/report.txt and DIR/accept/{msgs.bin,meta.json} (input of tcreplay and
//	    syz-tcaccept report, see tools/syz-tcaccept).
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/google/syzkaller/pkg/db"
	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "build" {
		fmt.Fprintf(os.Stderr, "usage: syz-tcseed build -log capture.log -out DIR [-combos N] [-seed S]\n")
		os.Exit(1)
	}
	build(os.Args[2:])
}

// Test is one tdc test as recorded in the capture log.
type Test struct {
	File  string // e.g. qdiscs/htb.json
	ID    string
	Devs  map[string]uint32
	Msgs  []*Msg
	pend  map[string]*Msg // pid/seq -> message waiting for an ack
	stage string
}

type Msg struct {
	Data  []byte
	Stage string // setup or cmd
	Acked bool
	Err   int
}

func (t *Test) Category() string {
	return filepath.Dir(t.File)
}

func parseLog(r io.Reader) ([]*Test, error) {
	var tests []*Test
	var cur *Test
	var pending []*Msg
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 1<<20), 64<<20)
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "T":
			if len(f) < 3 {
				continue
			}
			cur = &Test{File: f[1], ID: f[2], Devs: make(map[string]uint32), pend: make(map[string]*Msg)}
			tests = append(tests, cur)
		case "I":
			if cur != nil && len(f) == 3 {
				v, _ := strconv.ParseUint(f[2], 10, 32)
				cur.Devs[f[1]] = uint32(v)
			}
		case "C":
			// The command finished: its messages belong to its stage.
			if cur != nil && len(f) >= 2 {
				for _, m := range pending {
					m.Stage = f[1]
				}
				pending = nil
			}
		case "S":
			if cur == nil || len(f) != 3 {
				continue
			}
			data, err := hex.DecodeString(f[2])
			if err != nil || len(data) < 16 {
				continue
			}
			m := &Msg{Data: data}
			seq := binary.LittleEndian.Uint32(data[8:])
			cur.pend[f[1]+"/"+strconv.FormatUint(uint64(seq), 10)] = m
			cur.Msgs = append(cur.Msgs, m)
			pending = append(pending, m)
		case "A":
			if cur == nil || len(f) != 4 {
				continue
			}
			if m := cur.pend[f[1]+"/"+f[2]]; m != nil {
				m.Acked = true
				m.Err, _ = strconv.Atoi(f[3])
				delete(cur.pend, f[1]+"/"+f[2])
			}
		}
	}
	return tests, s.Err()
}

// counter counts per-kind numbers for the report.
type counter map[string]*kindStat

type kindStat struct {
	Captured, Decoded, Placed, Seeds int
}

func (c counter) get(kind string) *kindStat {
	if c[kind] == nil {
		c[kind] = new(kindStat)
	}
	return c[kind]
}

type catStat struct {
	Tests, TestsWithMsgs, Msgs, Accepted, Decoded, Exact, Placed, TestsWithTrees, Trees, Progs int
}

func build(args []string) {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	logFile := fs.String("log", "", "capture log (capture.sh output)")
	out := fs.String("out", "tcseed", "output dir")
	combos := fs.Int("combos", 200, "number of combined seeds (qdisc tree + filters of another test)")
	seed := fs.Int64("seed", 1, "random seed")
	verbose := fs.Bool("v", false, "print rejected messages")
	skip := fs.String("skip", "831f", "comma-separated tdc test ids to leave out "+
		"(831f: taprio with a 100ns cycle-time soft-locks the kernel)")
	unacked := fs.Bool("unacked", false, "use messages that were not accepted too (decoder testing)")
	fs.Parse(args)
	target, err := prog.GetTarget("linux", "amd64")
	check(err)
	f, err := os.Open(*logFile)
	check(err)
	tests, err := parseLog(f)
	f.Close()
	check(err)
	check(os.MkdirAll(filepath.Join(*out, "progs"), 0755))
	check(os.MkdirAll(filepath.Join(*out, "accept"), 0755))
	rs := rand.NewSource(*seed)
	rnd := rand.New(rs)

	actionSet := make(map[string]bool)
	for _, k := range target.TCKinds()["action"] {
		actionSet[k] = true
	}
	cats := make(map[string]*catStat)
	kinds := map[string]counter{"qdisc": {}, "class": {}, "filter": {}, "action": {}}
	reasons := make(map[string]int)
	type seedTree struct {
		name string
		tree *prog.TCTree
	}
	var seeds []seedTree
	skipped := make(map[string]bool)
	for _, id := range strings.Split(*skip, ",") {
		skipped[id] = true
	}
	for _, test := range tests {
		cs := cats[test.Category()]
		if cs == nil {
			cs = new(catStat)
			cats[test.Category()] = cs
		}
		cs.Tests++
		asm := target.NewTCAssembler(test.Devs["tc_veth0"])
		any := false
		for _, m := range test.Msgs {
			typ := binary.LittleEndian.Uint16(m.Data[4:])
			if typ != 36 && typ != 40 && typ != 44 && typ != 48 {
				continue // only RTM_NEW{QDISC,TCLASS,TFILTER,ACTION}
			}
			any = true
			cs.Msgs++
			role, kindList, actList := rawKinds(m.Data, actionSet)
			if role == "action" {
				kindList, actList = actList, nil
			}
			for _, k := range kindList {
				kinds[role].get(k).Captured++
			}
			for _, k := range actList {
				kinds["action"].get(k).Captured++
			}
			if (!m.Acked || m.Err != 0) && !*unacked {
				continue
			}
			cs.Accepted++
			dm, err := target.DecodeTCMsg(m.Data)
			if err != nil {
				reasons["decode: "+trimErr(err)]++
				if *verbose {
					fmt.Fprintf(os.Stderr, "%v %v: decode: %v\n", test.File, test.ID, err)
				}
				continue
			}
			cs.Decoded++
			if dm.Stats.Penalty == 0 {
				cs.Exact++
			}
			for _, k := range kindList {
				kinds[role].get(k).Decoded++
			}
			for _, k := range actList {
				kinds["action"].get(k).Decoded++
			}
			if err := asm.Add(dm); err != nil {
				reasons["assemble: "+err.Error()]++
				if *verbose {
					fmt.Fprintf(os.Stderr, "%v %v: assemble: %v\n", test.File, test.ID, err)
				}
				continue
			}
			cs.Placed++
		}
		if any {
			cs.TestsWithMsgs++
		}
		trees := asm.Trees(true)
		if len(trees) != 0 {
			cs.TestsWithTrees++
		}
		if skipped[test.ID] {
			reasons["skipped test "+test.ID]++
			trees = nil
		}
		for i, t := range trees {
			if err := t.Validate(); err != nil {
				reasons["validate: "+err.Error()]++
				continue
			}
			if t.Empty() {
				continue
			}
			cs.Trees++
			seeds = append(seeds, seedTree{fmt.Sprintf("%v-%v-%v", strings.ReplaceAll(
				strings.TrimSuffix(test.File, ".json"), "/", "_"), test.ID, i), t})
		}
	}
	// Combined seeds: a classful/bands qdisc tree + the filters of a filter/action seed.
	var bases, donors []seedTree
	for _, s := range seeds {
		if s.tree.Root != nil && len(s.tree.Root.Classes()) != 0 && s.tree.Root.AcceptsFilters() {
			bases = append(bases, s)
		}
		if len(s.tree.Filters()) != 0 {
			donors = append(donors, s)
		}
	}
	nseeds := len(seeds)
	for i := 0; i < *combos && len(bases) != 0 && len(donors) != 0; i++ {
		b, d := bases[rnd.Intn(len(bases))], donors[rnd.Intn(len(donors))]
		if t := prog.CombineTCTrees(rnd, b.tree, d.tree); t != nil && t.Validate() == nil {
			seeds = append(seeds, seedTree{fmt.Sprintf("combo%03d", i), t})
		}
	}

	// Lower, dedup and write.
	var records []db.Record
	seen := make(map[string]bool)
	var bin []byte
	var meta acceptMeta
	nprogs := 0
	for si, s := range seeds {
		p, origins, err := target.LowerTCTreeInfo(rs, s.tree)
		if err != nil {
			reasons["lower: "+err.Error()]++
			continue
		}
		data := p.Serialize()
		if seen[string(data)] {
			continue
		}
		seen[string(data)] = true
		if si < nseeds {
			cats[catOf(s.name)].Progs++
		}
		nprogs++
		records = append(records, db.Record{Val: data})
		check(os.WriteFile(filepath.Join(*out, "progs", s.name+".syz"), data, 0644))
		countKinds(s.tree, kinds)
		pm, msgs := acceptProg(target, p, s.tree, origins)
		hdr := uint32(len(msgs))
		if s.tree.Dev == prog.TCDevVeth {
			hdr |= 1 << 31
		}
		bin = binary.LittleEndian.AppendUint32(bin, hdr)
		for _, m := range msgs {
			bin = binary.LittleEndian.AppendUint32(bin, uint32(len(m)))
			bin = append(bin, m...)
		}
		meta.Progs = append(meta.Progs, pm)
	}
	bin = append(binary.LittleEndian.AppendUint32(nil, uint32(len(meta.Progs))), bin...)
	check(os.WriteFile(filepath.Join(*out, "accept", "msgs.bin"), bin, 0644))
	js, err := json.MarshalIndent(meta, "", "\t")
	check(err)
	check(os.WriteFile(filepath.Join(*out, "accept", "meta.json"), js, 0644))
	check(db.Create(filepath.Join(*out, "seeds.db"), 0, records))

	rep := new(strings.Builder)
	writeReport(rep, target, tests, cats, kinds, reasons, nseeds, len(seeds)-nseeds, nprogs)
	check(os.WriteFile(filepath.Join(*out, "report.txt"), []byte(rep.String()), 0644))
	fmt.Print(rep.String())
}

func catOf(name string) string {
	return strings.SplitN(name, "_", 2)[0]
}

func trimErr(err error) string {
	s := err.Error()
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// rawKinds returns the role, the kinds (TCA_KIND) and the action kinds (TCA_ACT_KIND)
// of a raw message.
func rawKinds(data []byte, actions map[string]bool) (string, []string, []string) {
	typ := binary.LittleEndian.Uint16(data[4:])
	l := min(int(binary.LittleEndian.Uint32(data)), len(data))
	if typ == 48 {
		// RTM_NEWACTION: tcamsg + TCA_ACT_TAB{actions}.
		var acts []string
		walkAttrs(data[min(20, l):l], func(t uint16, p []byte) {
			if t == 1 {
				acts = append(acts, actKinds(p, actions)...)
			}
		})
		return "action", nil, acts
	}
	role := map[uint16]string{36: "qdisc", 40: "class", 44: "filter"}[typ]
	if l < 36 {
		return role, nil, nil
	}
	var kinds, acts []string
	walkAttrs(data[36:l], func(t uint16, p []byte) {
		if t == 1 {
			kinds = append(kinds, cstr(p))
		}
		if t == 2 && role == "filter" {
			// Filter actions: *_ACT attributes are nested in TCA_OPTIONS.
			walkAttrs(p, func(_ uint16, p []byte) {
				acts = append(acts, actKinds(p, actions)...)
			})
		}
	})
	return role, kinds, acts
}

// actKinds returns TCA_ACT_KIND strings of a list of actions
// (data is a list of nested attributes, one per action).
func actKinds(data []byte, actions map[string]bool) []string {
	var res []string
	walkAttrs(data, func(_ uint16, a []byte) {
		walkAttrs(a, func(t uint16, k []byte) {
			if s := cstr(k); t == 1 && actions[s] {
				res = append(res, s)
			}
		})
	})
	return res
}

func isIdent(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c == '_' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func walkAttrs(data []byte, fn func(t uint16, payload []byte)) {
	for len(data) >= 4 {
		l := int(binary.LittleEndian.Uint16(data))
		if l < 4 || l > len(data) {
			return
		}
		fn(binary.LittleEndian.Uint16(data[2:])&0x3fff, data[4:l])
		l = (l + 3) &^ 3
		if l > len(data) {
			return
		}
		data = data[l:]
	}
}

func cstr(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func countKinds(t *prog.TCTree, kinds map[string]counter) {
	seen := make(map[string]bool)
	add := func(role, kind string) {
		kinds[role].get(kind).Placed++
		if !seen[role+kind] {
			seen[role+kind] = true
			kinds[role].get(kind).Seeds++
		}
	}
	for _, n := range t.Nodes() {
		if n.Role == prog.TCQdisc {
			add("qdisc", n.Kind)
		} else if !n.Implicit {
			add("class", n.Kind)
		}
	}
	for _, f := range t.Filters() {
		add("filter", f.Kind)
		for _, a := range f.Actions {
			add("action", a.Kind)
		}
	}
}

func writeReport(w io.Writer, target *prog.Target, tests []*Test, cats map[string]*catStat,
	kinds map[string]counter, reasons map[string]int, nseeds, ncombos, nprogs int) {
	fmt.Fprintf(w, "tdc tests: %v, seed trees: %v (+%v combined), unique programs: %v\n\n",
		len(tests), nseeds, ncombos, nprogs)
	fmt.Fprintf(w, "%-10s %6s %6s %6s %8s %8s %6s %7s %6s %6s %6s\n", "category", "tests", "w/msg",
		"msgs", "accepted", "decoded", "exact", "placed", "w/tree", "trees", "progs")
	var names []string
	for name := range cats {
		names = append(names, name)
	}
	sort.Strings(names)
	var tot catStat
	for _, name := range names {
		c := cats[name]
		fmt.Fprintf(w, "%-10s %6d %6d %6d %8d %8d %6d %7d %6d %6d %6d\n", name, c.Tests, c.TestsWithMsgs,
			c.Msgs, c.Accepted, c.Decoded, c.Exact, c.Placed, c.TestsWithTrees, c.Trees, c.Progs)
		tot.Tests += c.Tests
		tot.TestsWithMsgs += c.TestsWithMsgs
		tot.Msgs += c.Msgs
		tot.Accepted += c.Accepted
		tot.Decoded += c.Decoded
		tot.Exact += c.Exact
		tot.Placed += c.Placed
		tot.TestsWithTrees += c.TestsWithTrees
		tot.Trees += c.Trees
		tot.Progs += c.Progs
	}
	fmt.Fprintf(w, "%-10s %6d %6d %6d %8d %8d %6d %7d %6d %6d %6d\n", "total", tot.Tests, tot.TestsWithMsgs,
		tot.Msgs, tot.Accepted, tot.Decoded, tot.Exact, tot.Placed, tot.TestsWithTrees, tot.Trees, tot.Progs)
	fmt.Fprintf(w, "\n(msgs: captured RTM_NEW* requests; captured/decoded per kind count messages,\n"+
		" in-seeds counts tree elements in all unique programs, seeds = programs containing the kind)\n")
	all := target.TCKinds()
	for _, role := range []string{"qdisc", "class", "filter", "action"} {
		fmt.Fprintf(w, "\n%-16s %8s %8s %9s %6s\n", role, "captured", "decoded", "in-seeds", "seeds")
		c := kinds[role]
		var ks []string
		for k := range c {
			ks = append(ks, k)
		}
		for _, k := range all[role] {
			if c[k] == nil {
				ks = append(ks, k)
				c.get(k)
			}
		}
		sort.Strings(ks)
		var gaps []string
		for _, k := range ks {
			s := c[k]
			fmt.Fprintf(w, "%-16s %8d %8d %9d %6d\n", k, s.Captured, s.Decoded, s.Placed, s.Seeds)
			if s.Seeds == 0 {
				gaps = append(gaps, k)
			}
		}
		fmt.Fprintf(w, "no seeds: %v\n", strings.Join(gaps, " "))
	}
	fmt.Fprintf(w, "\nmessages lost (top reasons):\n")
	type kv struct {
		k string
		v int
	}
	var rs []kv
	for k, v := range reasons {
		rs = append(rs, kv{k, v})
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].v > rs[j].v || rs[i].v == rs[j].v && rs[i].k < rs[j].k })
	for i, r := range rs {
		if i == 30 {
			break
		}
		fmt.Fprintf(w, "%6d %v\n", r.v, r.k)
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}
