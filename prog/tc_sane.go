// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Sane parameter generation for TC trees.
//
// Randomly generated kind options are rejected by the kernel most of the time
// (rates/bursts, RED parameters, rate tables, required attributes, action control
// codes, ...), and a rejected qdisc wastes its whole subtree. The functions below
// post-process randomly generated options of a node/filter/action into a
// configuration the kernel accepts (with randomly chosen, sometimes edge, values).
// They are applied with probability tcSanePercent per element, so raw random
// options are still generated sometimes to exercise error paths.
//
// Constraints are taken from the kernel's *_init/*_change functions (v7.x).

package prog

import (
	"strings"
)

// tcSanePercent is the probability (in percent) that options of a generated
// qdisc/class/filter/action are sanitized.
const tcSanePercent = 88

func (g *tcGen) wantSane() bool {
	return g.r.Intn(100) < tcSanePercent
}

// ---------------------------------------------------------------------------
// Helpers for manipulation of netlink attribute arrays and values.

// tcAttrArray returns arg as an array of attribute unions (netlink attribute list), or nil.
func tcAttrArray(arg Arg) *GroupArg {
	arr, ok := arg.(*GroupArg)
	if !ok {
		return nil
	}
	at, ok := arr.Type().(*ArrayType)
	if !ok {
		return nil
	}
	if _, ok := at.Elem.(*UnionType); !ok {
		return nil
	}
	return arr
}

func tcAttrName(arr *GroupArg, e Arg) string {
	u := arr.Type().(*ArrayType).Elem.(*UnionType)
	return u.Fields[e.(*UnionArg).Index].Name
}

// has returns true if the attribute list contains attribute name.
func tcAttrHas(arr *GroupArg, name string) bool {
	return tcAttrGet(arr, name) != nil
}

// tcAttrGet returns the payload of the last attribute name in the list (or the whole
// union option if it has no payload field), or nil.
func tcAttrGet(arr *GroupArg, name string) Arg {
	if arr == nil {
		return nil
	}
	var res Arg
	for _, e := range arr.Inner {
		if tcAttrName(arr, e) == name {
			res = tcAttrPayload(e)
		}
	}
	return res
}

func tcAttrPayload(e Arg) Arg {
	if p := tcArgField(e, "payload"); p != nil {
		return p
	}
	return e.(*UnionArg).Option
}

// set makes sure the list contains exactly one attribute name (generating it if
// necessary) and returns its payload. Returns nil if there is no such attribute.
func (g *tcGen) attrSet(arr *GroupArg, name string) Arg {
	if arr == nil {
		return nil
	}
	u := arr.Type().(*ArrayType).Elem.(*UnionType)
	idx := tcUnionFieldIdx(u, name)
	if idx < 0 {
		return nil
	}
	var found Arg
	var keep []Arg
	for _, e := range arr.Inner {
		if e.(*UnionArg).Index == idx {
			if found != nil {
				continue
			}
			found = e
		}
		keep = append(keep, e)
	}
	if found == nil {
		found = MakeUnionArg(u, DirIn, g.generate(u.Fields[idx]), idx)
		keep = append(keep, found)
	}
	arr.Inner = keep
	return tcAttrPayload(found)
}

// drop removes all attributes with the given names.
func tcAttrDrop(arr *GroupArg, names ...string) {
	if arr == nil {
		return
	}
	var keep []Arg
	for _, e := range arr.Inner {
		drop := false
		for _, name := range names {
			if tcAttrName(arr, e) == name {
				drop = true
			}
		}
		if !drop {
			keep = append(keep, e)
		}
	}
	arr.Inner = keep
}

// keep removes all attributes except the given ones.
func tcAttrKeep(arr *GroupArg, names ...string) {
	if arr == nil {
		return
	}
	var keep []Arg
	for _, e := range arr.Inner {
		for _, name := range names {
			if tcAttrName(arr, e) == name {
				keep = append(keep, e)
				break
			}
		}
	}
	arr.Inner = keep
}

// tcSet sets the integer value of arg (or of the field at path in arg).
func tcSet(arg Arg, v uint64, path ...string) {
	if len(path) != 0 {
		arg = tcArgField(arg, path...)
	}
	switch a := arg.(type) {
	case *ConstArg:
		a.Val = v
	case *ResultArg:
		if a.Res == nil {
			a.Val = v
		}
	case *UnionArg:
		tcSet(a.Option, v)
	}
}

func tcGet(arg Arg, path ...string) uint64 {
	if len(path) != 0 {
		arg = tcArgField(arg, path...)
	}
	switch a := arg.(type) {
	case *ConstArg:
		return a.Val
	case *ResultArg:
		return a.Val
	}
	return 0
}

// tcSetData sets bytes of a buffer arg (or of an array of int8).
// For fixed-size buffers data is truncated/padded to the size.
func tcSetData(arg Arg, data []byte) {
	switch a := arg.(type) {
	case *DataArg:
		if a.Dir() == DirOut {
			return
		}
		if bt, ok := a.Type().(*BufferType); ok && !bt.Varlen() {
			buf := make([]byte, bt.Size())
			copy(buf, data)
			data = buf
		}
		a.SetData(data)
	case *GroupArg:
		for i, e := range a.Inner {
			if i < len(data) {
				tcSet(e, uint64(data[i]))
			} else {
				tcSet(e, 0)
			}
		}
	}
}

func tcGetData(arg Arg) []byte {
	switch a := arg.(type) {
	case *DataArg:
		if a.Dir() != DirOut {
			return a.Data()
		}
	case *GroupArg:
		var res []byte
		for _, e := range a.Inner {
			res = append(res, byte(tcGet(e)))
		}
		return res
	}
	return nil
}

// resize changes the number of elements of an array arg (new elements are generated).
func (g *tcGen) resize(arg Arg, n int) *GroupArg {
	arr, ok := arg.(*GroupArg)
	if !ok {
		return nil
	}
	at, ok := arr.Type().(*ArrayType)
	if !ok {
		return nil
	}
	if at.Kind == ArrayRangeLen {
		n = max(n, int(at.RangeBegin))
		if at.RangeEnd != 0 {
			n = min(n, int(at.RangeEnd))
		}
	}
	if len(arr.Inner) > n {
		arr.Inner = arr.Inner[:n]
	}
	for len(arr.Inner) < n {
		elem, _ := g.r.generateArg(g.s, at.Elem, DirIn)
		tcDetachArg(elem, g.t.Ifindex)
		arr.Inner = append(arr.Inner, elem)
	}
	return arr
}

// rng returns a random value in [lo, hi].
func (g *tcGen) rng(lo, hi uint64) uint64 {
	if hi <= lo {
		return lo
	}
	return lo + g.r.Uint64()%(hi-lo+1)
}

// pick returns a random element of vals.
func (g *tcGen) pick(vals ...uint64) uint64 {
	return vals[g.r.Intn(len(vals))]
}

// logRange returns a random value in [lo, hi] biased towards small orders of magnitude.
func (g *tcGen) logRange(lo, hi uint64) uint64 {
	if hi <= lo {
		return lo
	}
	bits := 0
	for (hi-lo)>>bits != 0 {
		bits++
	}
	b := 1 + g.r.Intn(bits)
	v := lo + g.r.Uint64()%(uint64(1)<<b)
	return min(v, hi)
}

// ---------------------------------------------------------------------------
// Common values.

// Control actions (include/uapi/linux/pkt_cls.h).
const (
	tcActUnspec    = 0xffffffff
	tcActOK        = 0
	tcActReclass   = 1
	tcActShot      = 2
	tcActPipe      = 3
	tcActStolen    = 4
	tcActQueued    = 5
	tcActRepeat    = 6
	tcActRedirect  = 7
	tcActTrap      = 8
	tcActJump      = 0x10000000
	tcActGotoChain = 0x20000000
)

// ctrlAction returns a valid control action.
func (g *tcGen) ctrlAction(allowGoto bool) uint64 {
	switch {
	case g.r.nOutOf(3, 10):
		return tcActOK
	case g.r.nOutOf(2, 7):
		return tcActPipe
	case g.r.nOutOf(2, 5):
		return tcActShot
	case allowGoto && g.r.oneOf(3):
		return tcActGotoChain | g.rng(0, 3)
	case g.r.oneOf(4):
		return tcActJump | 1
	default:
		return g.pick(tcActUnspec, tcActReclass, tcActStolen, tcActQueued, tcActRepeat,
			tcActRedirect, tcActTrap)
	}
}

// rate returns a random rate in bytes per second.
func (g *tcGen) rate() uint64 {
	switch {
	case g.r.oneOf(10):
		return g.rng(1, 1000)
	case g.r.oneOf(10):
		return g.rng(1<<28, 1<<32-1)
	default:
		return g.logRange(1000, 125000000)
	}
}

// ratespec fills tc_ratespec with a sane rate. If tab, cell_log is made usable for
// rate tables (qdisc_get_rtab).
func (g *tcGen) ratespec(rs Arg, rate uint64) {
	if rs == nil {
		return
	}
	tcSet(rs, rate, "rate")
	tcSet(rs, g.rng(1, 10), "cell_log")
	tcSet(rs, g.pick(0, 1, 1, 2), "linklayer") // UNAWARE, ETHERNET, ATM
	if g.r.nOutOf(3, 4) {
		tcSet(rs, 0, "overhead")
		tcSet(rs, 0, "cell_align")
		tcSet(rs, 0, "mpu")
	}
}

// redParams fills a tc_red_qopt-like struct with params accepted by red_check_params.
func (g *tcGen) redParams(p Arg, maxLimit uint64) {
	limit := g.logRange(1000, maxLimit)
	qmin := g.rng(1, max(1, limit/4))
	if g.r.oneOf(10) {
		qmin = 0
	}
	qmax := min(limit, qmin+g.rng(0, limit/2+1))
	tcSet(p, limit, "limit")
	tcSet(p, qmin, "qth_min")
	tcSet(p, qmax, "qth_max")
	wmax := uint64(31 - tcFls(qmax))
	tcSet(p, g.rng(0, min(wmax, 15)), "Wlog")
	tcSet(p, g.rng(0, 24), "Plog")
	tcSet(p, g.rng(0, 24), "Scell_log")
}

func tcFls(v uint64) int {
	n := 0
	for v != 0 {
		n++
		v >>= 1
	}
	return n
}

// redStab fills a RED_STAB_SIZE table with values < 32.
func (g *tcGen) redStab(arg Arg) {
	data := make([]byte, 256)
	for i := range data {
		data[i] = byte(g.r.Intn(32))
	}
	tcSetData(arg, data)
}

// bitfield32 makes value a subset of selector and selector a subset of valid.
func (g *tcGen) bitfield32(arg Arg, valid uint64) {
	if arg == nil {
		return
	}
	sel := g.rng(0, valid) & valid
	tcSet(arg, sel, "selector")
	tcSet(arg, g.rng(0, valid)&sel, "value")
}

func tcDevName(name string) []byte {
	buf := make([]byte, 16)
	copy(buf, name)
	return buf
}

// ---------------------------------------------------------------------------
// Qdiscs.

// saneQdisc post-processes options and extra attributes of a generated qdisc.
func (g *tcGen) saneQdisc(n *TCNode, root bool) {
	opts := tcPolicyArray(n.Options)
	payload := tcArgField(n.Options, "TCA_OPTIONS", "payload")
	switch n.Kind {
	case "sfq":
		g.saneSfq(payload)
	case "red":
		tcAttrDrop(opts, "TCA_RED_EARLY_DROP_BLOCK", "TCA_RED_MARK_BLOCK")
		g.redParams(g.attrSet(opts, "TCA_RED_PARMS"), 1<<24)
		g.redStab(g.attrSet(opts, "TCA_RED_STAB"))
		parms := g.attrSet(opts, "TCA_RED_PARMS")
		if g.r.oneOf(3) {
			tcSet(parms, 0, "flag")
			flags := g.attrSet(opts, "TCA_RED_FLAGS")
			g.bitfield32(flags, 0xf)
			// TC_RED_NODROP requires TC_RED_ECN.
			if v := tcGet(flags, "value"); v&8 != 0 {
				tcSet(flags, v|1, "value")
				tcSet(flags, tcGet(flags, "selector")|1, "selector")
			}
		} else {
			tcAttrDrop(opts, "TCA_RED_FLAGS")
			tcSet(parms, g.pick(0, 1, 2, 3, 4, 5), "flag")
		}
	case "choke":
		g.redParams(g.attrSet(opts, "TCA_CHOKE_PARMS"), 128*1024-1)
		g.redStab(g.attrSet(opts, "TCA_CHOKE_STAB"))
	case "gred":
		dps := g.attrSet(opts, "TCA_GRED_DPS")
		n := g.rng(1, 16)
		tcSet(dps, n, "DPs")
		tcSet(dps, g.rng(0, n-1), "def_DP")
		tcSet(dps, g.pick(0, 0, 1), "grio")
		tcSet(dps, g.pick(0, 0, 1, 2), "flags")
	case "tbf":
		g.saneTbf(opts)
	case "netem":
		g.saneNetem(payload)
	case "etf":
		parms := tcArgField(payload, "payload")
		tcSet(parms, 11, "clockid") // CLOCK_TAI
		tcSet(parms, g.logRange(0, 1<<31-1), "delta")
		tcSet(parms, tcGet(parms, "flags")&^2, "flags") // no TC_ETF_OFFLOAD_ON
	case "cbs":
		parms := tcArgField(payload, "payload")
		tcSet(parms, 0, "offload")
	case "fq":
		if v := tcAttrGet(opts, "TCA_FQ_BUCKETS_LOG"); v != nil {
			tcSet(v, g.rng(1, 18))
		}
		if v := tcAttrGet(opts, "TCA_FQ_INITIAL_QUANTUM"); v != nil {
			tcSet(v, g.logRange(0, 1<<20))
		}
		if v := tcAttrGet(opts, "TCA_FQ_RATE_ENABLE"); v != nil {
			tcSet(v, g.pick(0, 1))
		}
	case "ets":
		for _, e := range tcAttrArrayOf(tcAttrGet(opts, "TCA_ETS_QUANTA")) {
			tcSet(e, g.logRange(1, 1<<20), "payload")
		}
	case "hhf":
		g.saneHhf(opts)
	case "fq_codel", "codel", "pie", "fq_pie", "cake", "dualpi2", "sfb":
		g.saneAqm(n.Kind, opts, payload)
	case "plug":
		tcSet(payload, g.pick(0, 1, 2, 3), "action")
	case "htb":
		init := g.attrSet(opts, "TCA_HTB_INIT")
		tcSet(init, g.pick(0, 1, 10, g.rng(1, 100)), "rate2quantum")
		tcSet(init, g.rng(0, 16), "defcls")
	case "multiq":
		tcSet(payload, 0, "bands")
	case "mqprio":
		g.saneMqprio(payload)
	case "taprio":
		g.saneTaprio(opts)
	case "cake_mq":
		g.saneAqm("cake", opts, payload)
		if !g.r.oneOf(10) {
			// autorate-ingress is rejected for cake_mq (EOPNOTSUPP).
			tcAttrDrop(opts, "TCA_CAKE_AUTORATE")
		}
	}
	g.saneExtra(n.Extra, n.Kind, root)
	tcAssignSizes(g.r.target, n.Options)
}

// saneMqprioQopt makes a tc_mqprio_qopt valid for a device with tcVethQueues TX queues:
// 1..8 traffic classes with non-overlapping (unless overlap) queue ranges and a priomap
// that maps to existing traffic classes. hw is set to 0 (no offload).
func (g *tcGen) saneMqprioQopt(qopt Arg, overlap bool) int {
	r := g.r
	numTC := 1 + r.biasedRand(tcVethQueues, 3)
	if r.oneOf(6) {
		numTC = tcVethQueues
	}
	tcSet(qopt, uint64(numTC), "num_tc")
	tcSet(qopt, 0, "hw")
	counts := make([]uint64, tcVethQueues*2)
	offsets := make([]uint64, tcVethQueues*2)
	switch {
	case overlap && r.oneOf(3):
		// txtime-assist taprio: ranges may overlap.
		for i := 0; i < numTC; i++ {
			offsets[i] = uint64(r.Intn(tcVethQueues))
			counts[i] = 1 + uint64(r.Intn(tcVethQueues-int(offsets[i])))
		}
	case r.oneOf(3):
		// One queue per traffic class.
		for i := 0; i < numTC; i++ {
			offsets[i], counts[i] = uint64(i), 1
		}
	default:
		// Contiguous partition of (usually all) queues.
		queues := tcVethQueues
		if r.oneOf(6) {
			queues = numTC + r.Intn(tcVethQueues-numTC+1)
		}
		extra := queues - numTC
		off := uint64(0)
		for i := 0; i < numTC; i++ {
			c := 1
			if i == numTC-1 {
				c += extra
			} else if extra > 0 {
				d := r.Intn(extra + 1)
				c += d
				extra -= d
			}
			offsets[i], counts[i] = off, uint64(c)
			off += uint64(c)
		}
	}
	for i, e := range tcAttrArrayOf(tcArgField(qopt, "count")) {
		tcSet(e, counts[i])
	}
	for i, e := range tcAttrArrayOf(tcArgField(qopt, "offset")) {
		tcSet(e, offsets[i])
	}
	prio := make([]byte, 16)
	mode := r.Intn(3)
	for i := range prio {
		switch mode {
		case 0:
			prio[i] = byte(i % numTC)
		case 1:
			prio[i] = byte(r.Intn(numTC))
		default:
			prio[i] = byte(numTC - 1 - min(i, numTC-1))
		}
	}
	tcSetData(tcArgField(qopt, "prio_tc_map"), prio)
	return numTC
}

// saneMqprio: without offload (veth has no ndo_setup_tc) mqprio accepts only a valid
// tc_mqprio_qopt without attributes; mode/shaper/rates need hw offload and are
// generated rarely (rejected with EINVAL).
func (g *tcGen) saneMqprio(payload Arg) {
	g.saneMqprioQopt(tcArgField(payload, "qopt"), false)
	attrs := tcAttrArray(tcArgField(payload, "attrs"))
	if g.r.oneOf(20) {
		tcSet(tcArgField(payload, "qopt"), uint64(1+g.r.Intn(3)), "hw")
		if attrs != nil {
			tcSet(g.attrSet(attrs, "TCA_MQPRIO_MODE"), g.pick(0, 1))
			tcSet(g.attrSet(attrs, "TCA_MQPRIO_SHAPER"), g.pick(0, 1))
		}
		return
	}
	if attrs != nil {
		attrs.Inner = nil
	}
}

// Taprio flags (include/uapi/linux/pkt_sched.h).
const (
	tcTaprioTxtimeAssist = 0x1
	tcTaprioFullOffload  = 0x2
	tcClockTAI           = 11
)

// saneTaprio generates a valid software taprio schedule: a priomap (mqprio qopt), a
// list of sched entries with intervals that let a minimal frame out, base/cycle time
// and CLOCK_TAI. txtime-assist and full offload (EOPNOTSUPP on veth) are rare.
func (g *tcGen) saneTaprio(opts *GroupArg) {
	if opts == nil {
		return
	}
	r := g.r
	flags := uint64(0)
	switch {
	case r.oneOf(8):
		flags = tcTaprioTxtimeAssist
	case r.oneOf(15):
		flags = tcTaprioFullOffload
	}
	tcAttrKeep(opts, "TCA_TAPRIO_ATTR_SCHED_CYCLE_TIME_EXTENSION")
	numTC := g.saneMqprioQopt(g.attrSet(opts, "TCA_TAPRIO_ATTR_PRIOMAP"), flags == tcTaprioTxtimeAssist)
	if flags != 0 || r.oneOf(4) {
		tcSet(g.attrSet(opts, "TCA_TAPRIO_ATTR_FLAGS"), flags)
	}
	if flags == tcTaprioTxtimeAssist {
		tcSet(g.attrSet(opts, "TCA_TAPRIO_ATTR_TXTIME_DELAY"), g.logRange(0, 1<<20))
	}
	if flags != tcTaprioFullOffload {
		clock := uint64(tcClockTAI)
		if r.oneOf(6) {
			clock = g.pick(0, 1, 7) // REALTIME, MONOTONIC, BOOTTIME
		}
		tcSet(g.attrSet(opts, "TCA_TAPRIO_ATTR_SCHED_CLOCKID"), clock)
	}
	base := uint64(0)
	switch {
	case r.oneOf(3):
		base = g.logRange(1, 1<<40)
	case r.oneOf(6):
		base = 1 << 62 // far in the future: the schedule never starts
	}
	tcSet(g.attrSet(opts, "TCA_TAPRIO_ATTR_SCHED_BASE_TIME"), base)
	list := g.attrSet(opts, "TCA_TAPRIO_ATTR_SCHED_ENTRY_LIST")
	entries := g.resize(list, 1+r.biasedRand(8, 3))
	allGates := uint64(1)<<numTC - 1
	sum := uint64(0)
	for _, e := range tcAttrArrayOf(entries) {
		ent := tcAttrArray(tcArgField(e, "payload"))
		if ent == nil {
			continue
		}
		ent.Inner = nil
		cmd := uint64(0) // TC_TAPRIO_CMD_SET_GATES
		if r.oneOf(8) {
			cmd = g.pick(1, 2) // SET_AND_HOLD, SET_AND_RELEASE
		}
		tcSet(g.attrSet(ent, "TCA_TAPRIO_SCHED_ENTRY_CMD"), cmd)
		gates := allGates
		if r.nOutOf(2, 3) {
			gates = g.rng(1, allGates)
		}
		tcSet(g.attrSet(ent, "TCA_TAPRIO_SCHED_ENTRY_GATE_MASK"), gates)
		interval := g.logRange(1000, 1000000)
		sum += interval
		tcSet(g.attrSet(ent, "TCA_TAPRIO_SCHED_ENTRY_INTERVAL"), interval)
	}
	switch {
	case r.oneOf(3):
		// The kernel computes the cycle time as the sum of intervals.
	case r.oneOf(2):
		tcSet(g.attrSet(opts, "TCA_TAPRIO_ATTR_SCHED_CYCLE_TIME"), sum)
	default:
		tcSet(g.attrSet(opts, "TCA_TAPRIO_ATTR_SCHED_CYCLE_TIME"), sum+g.logRange(0, 1<<24))
	}
	if v := tcAttrGet(opts, "TCA_TAPRIO_ATTR_SCHED_CYCLE_TIME_EXTENSION"); v != nil {
		tcSet(v, g.logRange(0, 1<<20))
	}
}

// tcAttrArrayOf returns elements of an array arg (nil if arg is not an array).
func tcAttrArrayOf(arg Arg) []Arg {
	if arr, ok := arg.(*GroupArg); ok {
		if _, ok := arr.Type().(*ArrayType); ok {
			return arr.Inner
		}
	}
	return nil
}

func (g *tcGen) saneSfq(p Arg) {
	v0 := tcArgField(p, "v0")
	tcSet(v0, g.pick(0, 0, g.rng(256, 1<<16), g.rng(0, 1<<20)), "quantum")
	tcSet(v0, g.pick(0, 0, g.rng(1, 60)), "perturb_period")
	tcSet(v0, g.pick(0, g.rng(2, 128), g.logRange(2, 1<<16)), "limit")
	tcSet(v0, g.pick(0, 0, 1<<g.rng(1, 16)), "divisor")
	tcSet(v0, g.pick(0, g.rng(2, 128), g.logRange(2, 65536)), "flows")
	tcSet(p, g.pick(0, 0, g.rng(2, 127)), "depth")
	tcSet(p, g.pick(0, 1), "headdrop")
	if g.r.oneOf(3) {
		g.redParams(p, 1<<20)
		tcSet(p, g.pick(0, 1, 2), "flag")
	} else {
		tcSet(p, 0, "qth_min")
		tcSet(p, 0, "qth_max")
		tcSet(p, 0, "Wlog")
		tcSet(p, 0, "Scell_log")
	}
}

func (g *tcGen) saneTbf(opts *GroupArg) {
	tcAttrDrop(opts, "TCA_TBF_RTAB", "TCA_TBF_PTAB")
	parms := g.attrSet(opts, "TCA_TBF_PARMS")
	rate := g.rate()
	g.ratespec(tcArgField(parms, "rate"), rate)
	tcSet(parms, g.pick(1000, g.logRange(1, 1<<24), g.logRange(1, 1<<16)), "limit")
	// buffer is in psched ticks (64ns): make the burst (in bytes) non-zero.
	burst := g.logRange(1600, 1<<20)
	ticks := burst * 1000000000 / 64 / rate
	tcSet(parms, min(max(ticks, 1), 1<<32-1), "buffer")
	if g.r.nOutOf(1, 2) {
		tcSet(g.attrSet(opts, "TCA_TBF_BURST"), burst)
	} else {
		tcAttrDrop(opts, "TCA_TBF_BURST")
	}
	if !tcAttrHas(opts, "TCA_TBF_RATE64") && g.r.oneOf(4) {
		// Peak rate must be larger than rate.
		peak := min(rate+g.logRange(1, 1<<24), 1<<32-1)
		g.ratespec(tcArgField(parms, "peakrate"), peak)
		tcSet(parms, g.rng(1600, 9000), "mtu")
		if g.r.oneOf(2) {
			tcSet(g.attrSet(opts, "TCA_TBF_PBURST"), g.rng(1600, 9000))
		} else {
			tcAttrDrop(opts, "TCA_TBF_PBURST")
		}
		tcAttrDrop(opts, "TCA_TBF_PRATE64")
	} else {
		tcSet(parms, 0, "peakrate", "rate")
		tcAttrDrop(opts, "TCA_TBF_PRATE64", "TCA_TBF_PBURST")
	}
}

func (g *tcGen) saneNetem(p Arg) {
	qopt := tcArgField(p, "qopt")
	tcSet(qopt, g.pick(0, g.logRange(0, 1<<20), g.logRange(0, 1<<26)), "latency")
	tcSet(qopt, g.pick(1000, g.logRange(1, 1<<16), g.logRange(0, 1<<20)), "limit")
	tcSet(qopt, g.pick(0, 0, 0, g.rng(0, 1<<32-1), 1<<32-1), "loss")
	tcSet(qopt, g.pick(0, 0, 0, g.rng(1, 10)), "gap")
	tcSet(qopt, g.pick(0, 0, 0, 0, g.rng(0, 1<<32-1)), "duplicate")
	tcSet(qopt, g.pick(0, 0, g.logRange(0, 1<<20)), "jitter")
	attrs := tcAttrArray(tcArgField(p, "attrs"))
	if attrs == nil {
		return
	}
	if dist := tcAttrGet(attrs, "TCA_NETEM_DELAY_DIST"); dist != nil {
		data := tcGetData(dist)
		if len(data) < 2 {
			data = append(data, 0, 0)
		}
		tcSetData(dist, data[:len(data)&^1])
	}
	if slot := tcAttrGet(attrs, "TCA_NETEM_SLOT"); slot != nil {
		lo, hi := g.logRange(0, 1<<40), g.logRange(0, 1<<40)
		if lo > hi {
			lo, hi = hi, lo
		}
		tcSet(slot, lo, "min_delay")
		tcSet(slot, hi, "max_delay")
		tcSet(slot, g.logRange(0, 1<<20), "dist_delay")
		tcSet(slot, g.logRange(0, 1<<20), "dist_jitter")
		tcSet(slot, g.logRange(0, 1<<16), "max_packets")
		tcSet(slot, g.logRange(0, 1<<24), "max_bytes")
	}
	for _, name := range []string{"TCA_NETEM_LATENCY64", "TCA_NETEM_JITTER64"} {
		if v := tcAttrGet(attrs, name); v != nil {
			tcSet(v, g.logRange(0, 1<<40))
		}
	}
	if loss := tcAttrGet(attrs, "TCA_NETEM_LOSS"); loss != nil && g.r.oneOf(2) {
		tcAttrDrop(attrs, "TCA_NETEM_LOSS")
	}
}

func (g *tcGen) saneHhf(opts *GroupArg) {
	for _, e := range opts.Inner {
		v := tcAttrPayload(e)
		switch tcAttrName(opts, e) {
		case "TCA_HHF_QUANTUM", "TCA_HHF_HH_FLOWS_LIMIT", "TCA_HHF_BACKLOG_LIMIT", "TCA_HHF_NON_HH_WEIGHT":
			tcSet(v, g.logRange(1, 1<<16))
		case "TCA_HHF_ADMIT_BYTES", "TCA_HHF_EVICT_TIMEOUT", "TCA_HHF_RESET_TIMEOUT":
			tcSet(v, g.logRange(1, 1<<24))
		}
	}
}

// saneAqm bounds values of AQM qdiscs (mostly accepted anyway).
func (g *tcGen) saneAqm(kind string, opts *GroupArg, payload Arg) {
	if opts == nil {
		if kind == "sfb" {
			parms := tcArgField(payload, "payload")
			tcSet(parms, g.pick(0, g.logRange(1, 1<<16)), "limit")
		}
		return
	}
	for _, e := range opts.Inner {
		name := tcAttrName(opts, e)
		v := tcAttrPayload(e)
		switch {
		case strings.HasSuffix(name, "_LIMIT"), strings.HasSuffix(name, "_FLOWS"),
			strings.HasSuffix(name, "_QUANTUM"), strings.HasSuffix(name, "MEMORY"):
			tcSet(v, g.logRange(1, 1<<20))
		case strings.HasSuffix(name, "_TARGET"), strings.HasSuffix(name, "_INTERVAL"),
			strings.HasSuffix(name, "_TUPDATE"), strings.HasSuffix(name, "_RTT"),
			strings.HasSuffix(name, "CE_THRESHOLD"):
			tcSet(v, g.logRange(1, 1<<24))
		case name == "TCA_FQ_CODEL_DROP_BATCH_SIZE":
			tcSet(v, g.logRange(1, 1<<10))
		case name == "TCA_CAKE_BASE_RATE64":
			tcSet(v, g.pick(0, g.rate()))
		case name == "TCA_DUALPI2_ALPHA", name == "TCA_DUALPI2_BETA":
			tcSet(v, g.logRange(0, 1<<23))
		case name == "TCA_DUALPI2_STEP_THRESH_PKTS", name == "TCA_DUALPI2_STEP_THRESH_US":
			tcSet(v, g.logRange(0, 1<<20))
		}
	}
	if kind == "dualpi2" {
		// Only one of the step thresholds may be given.
		if tcAttrHas(opts, "TCA_DUALPI2_STEP_THRESH_PKTS") {
			tcAttrDrop(opts, "TCA_DUALPI2_STEP_THRESH_US")
		}
	}
}

// saneExtra fixes top-level attributes of qdiscs/classes (TCA_RATE, TCA_STAB, blocks).
func (g *tcGen) saneExtra(extra []Arg, kind string, root bool) {
	for _, e := range extra {
		ua, ok := e.(*UnionArg)
		if !ok {
			continue
		}
		u := ua.Type().(*UnionType)
		p := tcAttrPayload(ua)
		switch u.Fields[ua.Index].Name {
		case "TCA_RATE":
			tcSet(p, uint64(int64(g.rng(0, 5))-2)&0xff, "interval")
			tcSet(p, g.rng(1, 30), "ewma_log")
		case "TCA_STAB":
			base := tcArgField(p, "TCA_STAB_BASE", "payload")
			tcSet(base, g.rng(0, 10), "cell_log")
			tcSet(base, g.rng(0, 10), "size_log")
			if data, ok := tcArgField(p, "TCA_STAB_DATA", "payload").(*GroupArg); ok {
				g.resize(data, int(g.pick(0, 0, 1, 8, uint64(g.r.Intn(64)))))
			}
		case "TCA_INGRESS_BLOCK", "TCA_EGRESS_BLOCK":
			tcSet(p, g.rng(1, 8))
		}
	}
}

// saneQdiscExtra decides which extra attributes are allowed for a qdisc.
func tcExtraAllowed(name, kind string, root bool) bool {
	switch name {
	case "TCA_STAB":
		return root
	case "TCA_RATE":
		// "Cannot attach rate estimator to a multi-queue root qdisc".
		return kind != "mq" && kind != "mqprio" && kind != "cake_mq"
	case "TCA_INGRESS_BLOCK":
		return kind == "ingress" || kind == "clsact"
	case "TCA_EGRESS_BLOCK":
		return kind == "clsact"
	}
	return true
}

// ---------------------------------------------------------------------------
// Classes.

func (g *tcGen) saneClass(n *TCNode) {
	opts := tcPolicyArray(n.Options)
	switch n.Kind {
	case "htb":
		tcAttrDrop(opts, "TCA_HTB_OFFLOAD")
		parms := g.attrSet(opts, "TCA_HTB_PARMS")
		rate := g.rate()
		g.ratespec(tcArgField(parms, "rate"), rate)
		g.ratespec(tcArgField(parms, "ceil"), min(rate+g.pick(0, g.logRange(0, 1<<24)), 1<<32-1))
		tcSet(parms, g.logRange(0, 1<<20), "buffer")
		tcSet(parms, g.logRange(0, 1<<20), "cbuffer")
		tcSet(parms, g.pick(0, 0, g.rng(1000, 200000)), "quantum")
		tcSet(parms, 0, "level")
		tcSet(parms, g.rng(0, 7), "prio")
		for _, name := range []string{"TCA_HTB_RATE64", "TCA_HTB_CEIL64"} {
			if g.r.oneOf(2) {
				tcAttrDrop(opts, name)
			}
		}
		if tcAttrHas(opts, "TCA_HTB_CEIL64") && !tcAttrHas(opts, "TCA_HTB_RATE64") {
			tcAttrDrop(opts, "TCA_HTB_CEIL64")
		}
		if r64, c64 := tcAttrGet(opts, "TCA_HTB_RATE64"), tcAttrGet(opts, "TCA_HTB_CEIL64"); r64 != nil {
			tcSet(r64, g.rng(1<<32, 1<<40))
			if c64 != nil {
				tcSet(c64, tcGet(r64)+g.logRange(0, 1<<30))
			}
		}
	case "hfsc":
		for _, name := range []string{"TCA_HFSC_RSC", "TCA_HFSC_FSC", "TCA_HFSC_USC"} {
			sc := tcAttrGet(opts, name)
			if sc == nil {
				continue
			}
			tcSet(sc, g.pick(0, g.rate()), "m1")
			tcSet(sc, g.pick(0, g.logRange(0, 1<<20)), "d")
			tcSet(sc, g.rate(), "m2")
		}
		if !tcAttrHas(opts, "TCA_HFSC_RSC") && !tcAttrHas(opts, "TCA_HFSC_FSC") {
			sc := g.attrSet(opts, "TCA_HFSC_FSC")
			tcSet(sc, 0, "m1")
			tcSet(sc, 0, "d")
			tcSet(sc, g.rate(), "m2")
		}
	case "qfq":
		tcSet(g.attrSet(opts, "TCA_QFQ_LMAX"), g.pick(512, 1514, 65536, g.rng(512, 65536)))
		if g.r.nOutOf(1, 2) {
			tcSet(g.attrSet(opts, "TCA_QFQ_WEIGHT"), g.pick(1, 1024, g.rng(1, 1024)))
		} else {
			tcAttrDrop(opts, "TCA_QFQ_WEIGHT")
		}
	case "drr":
		if v := tcArgField(n.Options, "TCA_OPTIONS", "payload", "payload"); v != nil {
			tcSet(v, g.pick(1, 1514, 65536, g.logRange(1, 1<<24)))
		}
	}
	g.saneExtra(n.Extra, n.Kind, false)
	tcAssignSizes(g.r.target, n.Options)
}

// ---------------------------------------------------------------------------
// Filters.

func (g *tcGen) saneFilter(f *TCFilter, ingress bool) {
	opts := tcPolicyArray(f.Options)
	if opts == nil {
		return
	}
	switch f.Kind {
	case "basic":
		tcAttrDrop(opts, "TCA_BASIC_POLICE")
		g.saneEmatches(opts, "TCA_BASIC_EMATCHES")
	case "cgroup":
		tcAttrDrop(opts, "TCA_CGROUP_POLICE")
		g.saneEmatches(opts, "TCA_CGROUP_EMATCHES")
	case "flow":
		tcAttrDrop(opts, "TCA_FLOW_POLICE")
		g.saneEmatches(opts, "TCA_FLOW_EMATCHES")
		hash := g.r.oneOf(2)
		mode := tcAttrGet(opts, "TCA_FLOW_MODE")
		if mode == nil && hash {
			mode = g.attrSet(opts, "TCA_FLOW_MODE")
		}
		if mode != nil {
			if hash {
				tcSet(mode, 1) // FLOW_MODE_HASH
			} else {
				tcSet(mode, 0) // FLOW_MODE_MAP
			}
		}
		keys := uint64(1) << g.rng(0, 16)
		if hash {
			keys |= g.rng(0, 0x1ffff)
		} else {
			tcAttrDrop(opts, "TCA_FLOW_PERTURB")
		}
		tcSet(g.attrSet(opts, "TCA_FLOW_KEYS"), keys)
		if bc := tcAttrGet(opts, "TCA_FLOW_BASECLASS"); bc != nil {
			tcSet(bc, g.rng(1, 16), "minor")
			tcSet(bc, 0, "major")
		}
		if v := tcAttrGet(opts, "TCA_FLOW_PERTURB"); v != nil {
			tcSet(v, g.rng(0, 60))
		}
	case "fw":
		tcAttrDrop(opts, "TCA_FW_POLICE")
		if v := tcAttrGet(opts, "TCA_FW_INDEV"); v != nil {
			tcSetData(v, tcDevName("lo"))
		}
	case "matchall":
		if v := tcAttrGet(opts, "TCA_MATCHALL_FLAGS"); v != nil {
			tcSet(v, g.pick(0, 1))
		}
	case "route":
		tcAttrDrop(opts, "TCA_ROUTE4_POLICE")
		if v := tcAttrGet(opts, "TCA_ROUTE4_TO"); v != nil {
			tcSet(v, g.rng(0, 255))
		}
		if v := tcAttrGet(opts, "TCA_ROUTE4_FROM"); v != nil {
			tcSet(v, g.rng(0, 255))
			tcAttrDrop(opts, "TCA_ROUTE4_IIF")
		}
	case "u32":
		g.saneU32(opts)
	case "flower":
		g.saneFlower(opts)
	case "bpf":
		g.saneBpf(opts, "TCA_BPF_OPS", "TCA_BPF_FD")
		tcAttrDrop(opts, "TCA_BPF_POLICE")
		if v := tcAttrGet(opts, "TCA_BPF_FLAGS"); v != nil {
			tcSet(v, g.pick(0, 1))
		}
		if v := tcAttrGet(opts, "TCA_BPF_FLAGS_GEN"); v != nil {
			tcSet(v, g.pick(0, 1))
		}
	}
	for _, e := range f.Extra {
		ua := e.(*UnionArg)
		switch ua.Type().(*UnionType).Fields[ua.Index].Name {
		case "TCA_CHAIN":
			tcSet(tcAttrPayload(ua), g.pick(0, 0, 1, 2, 3))
		case "TCA_RATE":
			g.saneExtra([]Arg{e}, f.Kind, false)
		}
	}
	tcAssignSizes(g.r.target, f.Options)
}

func (g *tcGen) saneU32(opts *GroupArg) {
	tcAttrDrop(opts, "TCA_U32_POLICE", "TCA_U32_HASH", "TCA_U32_LINK")
	if tcAttrHas(opts, "TCA_U32_DIVISOR") && g.r.oneOf(8) {
		// Create a hash table (no selector needed).
		tcSet(tcAttrGet(opts, "TCA_U32_DIVISOR"), 1<<g.rng(0, 8))
		tcAttrKeep(opts, "TCA_U32_DIVISOR", "TCA_U32_FLAGS")
	} else {
		tcAttrDrop(opts, "TCA_U32_DIVISOR")
		sel := g.attrSet(opts, "TCA_U32_SEL")
		keys := g.resize(tcArgField(sel, "keys"), int(g.rng(0, 4)))
		if keys != nil {
			tcSet(sel, uint64(len(keys.Inner)), "nkeys")
			for _, k := range keys.Inner {
				tcSet(k, g.pick(0, 4, 8, 12, 16, 20, g.rng(0, 64)&^3), "off")
				if g.r.nOutOf(3, 4) {
					tcSet(k, 0, "offmask")
				}
			}
		}
		tcSet(sel, g.rng(0, 15), "offshift")
		tcSet(sel, g.pick(0, 1, g.rng(0, 15)), "flags")
	}
	if v := tcAttrGet(opts, "TCA_U32_FLAGS"); v != nil {
		tcSet(v, g.pick(0, 1))
	}
	if v := tcAttrGet(opts, "TCA_U32_INDEV"); v != nil {
		tcSetData(v, tcDevName("lo"))
	}
	if v := tcAttrGet(opts, "TCA_U32_MARK"); v != nil {
		tcSet(v, tcGet(v, "val")&tcGet(v, "mask"), "val")
	}
}

// tcFlowerSafe are flower attributes that are accepted with any value.
var tcFlowerSafe = []string{
	"TCA_FLOWER_CLASSID", "TCA_FLOWER_ACT", "TCA_FLOWER_INDEV", "TCA_FLOWER_FLAGS",
	"TCA_FLOWER_KEY_ETH_DST", "TCA_FLOWER_KEY_ETH_DST_MASK",
	"TCA_FLOWER_KEY_ETH_SRC", "TCA_FLOWER_KEY_ETH_SRC_MASK", "TCA_FLOWER_KEY_ETH_TYPE",
	"TCA_FLOWER_KEY_IP_PROTO", "TCA_FLOWER_KEY_IPV4_SRC", "TCA_FLOWER_KEY_IPV4_SRC_MASK",
	"TCA_FLOWER_KEY_IPV4_DST", "TCA_FLOWER_KEY_IPV4_DST_MASK", "TCA_FLOWER_KEY_IPV6_SRC",
	"TCA_FLOWER_KEY_IPV6_SRC_MASK", "TCA_FLOWER_KEY_IPV6_DST", "TCA_FLOWER_KEY_IPV6_DST_MASK",
	"TCA_FLOWER_KEY_TCP_SRC", "TCA_FLOWER_KEY_TCP_DST", "TCA_FLOWER_KEY_UDP_SRC",
	"TCA_FLOWER_KEY_UDP_DST", "TCA_FLOWER_KEY_TCP_SRC_MASK", "TCA_FLOWER_KEY_TCP_DST_MASK",
	"TCA_FLOWER_KEY_UDP_SRC_MASK", "TCA_FLOWER_KEY_UDP_DST_MASK",
	"TCA_FLOWER_KEY_VLAN_ID", "TCA_FLOWER_KEY_VLAN_PRIO", "TCA_FLOWER_KEY_VLAN_ETH_TYPE",
	"TCA_FLOWER_KEY_ENC_KEY_ID", "TCA_FLOWER_KEY_ENC_IPV4_SRC", "TCA_FLOWER_KEY_ENC_IPV4_SRC_MASK",
	"TCA_FLOWER_KEY_ENC_IPV4_DST", "TCA_FLOWER_KEY_ENC_IPV4_DST_MASK",
	"TCA_FLOWER_KEY_ICMPV4_CODE", "TCA_FLOWER_KEY_ICMPV4_TYPE",
	"TCA_FLOWER_KEY_ARP_SIP", "TCA_FLOWER_KEY_ARP_SIP_MASK", "TCA_FLOWER_KEY_ARP_TIP",
	"TCA_FLOWER_KEY_ARP_TIP_MASK", "TCA_FLOWER_KEY_ARP_OP", "TCA_FLOWER_KEY_ARP_OP_MASK",
	"TCA_FLOWER_KEY_IP_TOS", "TCA_FLOWER_KEY_IP_TOS_MASK", "TCA_FLOWER_KEY_IP_TTL",
	"TCA_FLOWER_KEY_IP_TTL_MASK", "TCA_FLOWER_KEY_TCP_FLAGS", "TCA_FLOWER_KEY_TCP_FLAGS_MASK",
	"TCA_FLOWER_KEY_CT_ZONE", "TCA_FLOWER_KEY_CT_ZONE_MASK", "TCA_FLOWER_KEY_CT_MARK",
	"TCA_FLOWER_KEY_CT_MARK_MASK", "TCA_FLOWER_KEY_PORT_SRC_MIN", "TCA_FLOWER_KEY_PORT_SRC_MAX",
	"TCA_FLOWER_KEY_PORT_DST_MIN", "TCA_FLOWER_KEY_PORT_DST_MAX",
	"TCA_FLOWER_KEY_MPLS_TTL", "TCA_FLOWER_KEY_MPLS_TC", "TCA_FLOWER_KEY_MPLS_BOS",
	"TCA_FLOWER_KEY_MPLS_LABEL",
}

func (g *tcGen) saneFlower(opts *GroupArg) {
	tcAttrKeep(opts, tcFlowerSafe...)
	if v := tcAttrGet(opts, "TCA_FLOWER_FLAGS"); v != nil {
		tcSet(v, g.pick(0, 1))
	}
	if v := tcAttrGet(opts, "TCA_FLOWER_INDEV"); v != nil {
		tcSetData(v, tcDevName("lo"))
	}
	if v := tcAttrGet(opts, "TCA_FLOWER_KEY_VLAN_PRIO"); v != nil {
		tcSet(v, g.rng(0, 7))
	}
	if v := tcAttrGet(opts, "TCA_FLOWER_KEY_MPLS_TC"); v != nil {
		tcSet(v, g.rng(0, 7))
	}
	if v := tcAttrGet(opts, "TCA_FLOWER_KEY_MPLS_BOS"); v != nil {
		tcSet(v, g.rng(0, 1))
	}
	if v := tcAttrGet(opts, "TCA_FLOWER_KEY_MPLS_LABEL"); v != nil {
		tcSet(v, g.rng(0, 0xfffff))
	}
	// Port ranges: min < max.
	for _, dir := range []string{"SRC", "DST"} {
		lo := tcAttrGet(opts, "TCA_FLOWER_KEY_PORT_"+dir+"_MIN")
		hi := tcAttrGet(opts, "TCA_FLOWER_KEY_PORT_"+dir+"_MAX")
		if lo == nil || hi == nil {
			tcAttrDrop(opts, "TCA_FLOWER_KEY_PORT_"+dir+"_MIN", "TCA_FLOWER_KEY_PORT_"+dir+"_MAX")
			continue
		}
		// sock_port is a big endian proc type: use small values.
		tcSet(lo, g.rng(0, 10))
		tcSet(hi, g.rng(11, 20))
	}
}

// saneEmatches replaces an ematch tree with a valid one (or removes it).
// The kernel (tcf_em_tree_validate) requires list attribute types 1..n in order,
// nmatches == n, valid relation flags, container references pointing forward.
// Trees are added to filters that support them even if the options had none.
func (g *tcGen) saneEmatches(opts *GroupArg, name string) {
	if g.r.oneOf(3) {
		tcAttrDrop(opts, name)
		return
	}
	tree := tcAttrArray(g.attrSet(opts, name))
	if tree == nil {
		tcAttrDrop(opts, name)
		return
	}
	tree.Inner = nil
	hdr := g.attrSet(tree, "TCA_EMATCH_TREE_HDR")
	list := tcAttrArray(g.attrSet(tree, "TCA_EMATCH_TREE_LIST"))
	if hdr == nil || list == nil {
		tcAttrDrop(opts, name)
		return
	}
	n := 1 + g.r.biasedRand(5, 3)
	list.Inner = nil
	u := list.Type().(*ArrayType).Elem.(*UnionType)
	kinds := []string{"TCF_EM_CMP", "TCF_EM_NBYTE", "TCF_EM_U32", "TCF_EM_META", "TCF_EM_META",
		"TCF_EM_TEXT", "TCF_EM_TEXT", "TCF_EM_CANID"}
	for i := 0; i < n; i++ {
		kind := kinds[g.r.Intn(len(kinds))]
		if i < n-1 && g.r.oneOf(4) {
			kind = "TCF_EM_CONTAINER"
		}
		idx := tcUnionFieldIdx(u, kind)
		if idx < 0 {
			continue
		}
		e := MakeUnionArg(u, DirIn, g.generate(u.Fields[idx]), idx)
		pos := len(list.Inner)
		tcSet(e, uint64(pos+1), "nla_type")
		rel := g.pick(1, 1, 2) // AND, OR
		if i == n-1 {
			rel = 0 // END
		}
		tcSet(e, rel|g.pick(0, 0, 4), "payload", "header", "flags") // TCF_EM_INVERT
		payload := tcArgField(e, "payload", "payload")
		switch kind {
		case "TCF_EM_CONTAINER":
			// Reference to a later match (in [pos+1, n-1]).
			ref := uint32(pos + 1 + g.r.Intn(n-1-pos))
			data := []byte{byte(ref), byte(ref >> 8), byte(ref >> 16), byte(ref >> 24)}
			if arr := g.resize(payload, 4); arr != nil {
				tcSetData(arr, data)
			} else {
				tcSetData(payload, data)
			}
		case "TCF_EM_META":
			g.saneEmMeta(payload)
		case "TCF_EM_TEXT":
			from, to := g.r.Intn(3), g.r.Intn(3)
			if from > to {
				from, to = to, from
			}
			tcSet(payload, uint64(from), "from_layer")
			tcSet(payload, uint64(to), "to_layer")
			fo, tof := tcGet(payload, "from_offset"), tcGet(payload, "to_offset")
			if from == to && fo > tof {
				tcSet(payload, tof, "from_offset")
				tcSet(payload, fo, "to_offset")
			}
			if g.r.nOutOf(2, 3) {
				tcSet(payload, 0, "from_offset")
				tcSet(payload, uint64(g.pick(64, 128, 1500, 0xffff)), "to_offset")
			}
		}
		list.Inner = append(list.Inner, e)
	}
	tcSet(hdr, uint64(len(list.Inner)), "nmatches")
	if len(list.Inner) != n {
		// A kind is missing in the descriptions: references may be dangling.
		tcAttrDrop(opts, name)
	}
}

// tcMetaIntIDs are meta ids supported for the int type (em_meta.c __meta_ops).
var tcMetaIntIDs = []uint64{
	0 /*VALUE*/, 1 /*RANDOM*/, 2, 3, 4 /*LOADAVG*/, 5 /*DEV*/, 6 /*PRIORITY*/, 7, /*PROTOCOL*/
	8 /*PKTTYPE*/, 9 /*PKTLEN*/, 10 /*DATALEN*/, 11 /*MACLEN*/, 12 /*NFMARK*/, 13, /*TCINDEX*/
	14 /*RTCLASSID*/, 15 /*RTIIF*/, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
	30, 31, 32, 33, 34, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45 /*SK_**/, 46 /*VLAN_TAG*/, 47, /*RXHASH*/
}

// saneEmMeta makes a meta ematch (array of meta_policy) comparing an int meta value
// (skb/socket field) with a constant.
func (g *tcGen) saneEmMeta(payload Arg) {
	arr := tcAttrArray(payload)
	if arr == nil {
		return
	}
	arr.Inner = nil
	hdr := g.attrSet(arr, "TCA_EM_META_HDR")
	if hdr == nil {
		return
	}
	const typeInt = 1 << 12
	tcSet(hdr, typeInt|tcMetaIntIDs[g.r.Intn(len(tcMetaIntIDs))], "left", "kind")
	tcSet(hdr, typeInt, "right", "kind") // TCF_META_ID_VALUE
	tcSet(hdr, 0, "left", "shift")
	tcSet(hdr, 0, "right", "shift")
	rv := tcAttrArray(g.attrSet(arr, "TCA_EM_META_RVALUE"))
	if rv == nil {
		return
	}
	rv = g.resize(rv, 1)
	vu := rv.Type().(*ArrayType).Elem.(*UnionType)
	if idx := tcUnionFieldIdx(vu, "TCF_META_TYPE_INT"); idx >= 0 {
		rv.Inner[0] = MakeUnionArg(vu, DirIn, g.generate(vu.Fields[idx]), idx)
	}
}

// saneBpf generates a classic BPF program (accepted by bpf_check_classic).
func (g *tcGen) saneBpf(opts *GroupArg, opsName, fdName string) {
	tcAttrDrop(opts, fdName)
	ops := g.attrSet(opts, opsName)
	if ops == nil {
		return
	}
	// cls_bpf: TCA_BPF_OPS is a struct {OPS_LEN, OPS} attribute; act_bpf: plain OPS attribute.
	progArg := tcArgField(ops, opsName, "payload")
	if progArg == nil {
		progArg = ops
	}
	prog := g.resize(progArg, 0)
	if prog == nil {
		return
	}
	const (
		bpfLdLen   = 0x80 // BPF_LD|BPF_W|BPF_LEN
		bpfLdAbsB  = 0x30 // BPF_LD|BPF_B|BPF_ABS
		bpfAndK    = 0x54 // BPF_ALU|BPF_AND|BPF_K
		bpfJeqK    = 0x15 // BPF_JMP|BPF_JEQ|BPF_K
		bpfRetK    = 0x06
		bpfRetA    = 0x16
		bpfLdImmK  = 0x00 // BPF_LD|BPF_W|BPF_IMM
		bpfTxa     = 0x87
		bpfRetMax  = 0xffffffff
		bpfMaxInsn = 4
	)
	type insn struct {
		code   uint64
		jt, jf uint64
		k      uint64
	}
	var insns []insn
	switch g.r.Intn(4) {
	case 0:
		insns = []insn{{bpfRetK, 0, 0, g.pick(0, bpfRetMax, g.rng(1, 0x10010))}}
	case 1:
		insns = []insn{{bpfLdLen, 0, 0, 0}, {bpfAndK, 0, 0, g.rng(0, 0xff)}, {bpfRetA, 0, 0, 0}}
	case 2:
		insns = []insn{{bpfLdAbsB, 0, 0, g.rng(0, 40)}, {bpfJeqK, 0, 1, g.rng(0, 255)},
			{bpfRetK, 0, 0, bpfRetMax}, {bpfRetK, 0, 0, 0}}
	default:
		insns = []insn{{bpfLdImmK, 0, 0, g.rng(0, 0x10010)}, {bpfRetA, 0, 0, 0}}
	}
	g.resize(prog, len(insns))
	for i, in := range insns {
		e := prog.Inner[i]
		tcSet(e, in.code, "code")
		tcSet(e, in.jt, "jt")
		tcSet(e, in.jf, "jf")
		tcSet(e, in.k, "k")
	}
}

// ---------------------------------------------------------------------------
// Actions.

// saneAction post-processes a generated tca_actions arg. ingress is true for filters
// of ingress/clsact qdiscs. Returns false if the action kind can't be used.
func (g *tcGen) saneAction(arg Arg, kind string, ingress bool) bool {
	// Common action attributes (tcf_action_policy).
	arg = tcArgField(arg, "payload")
	if cookie := tcArgField(arg, "TCA_ACT_COOKIE", "payload"); cookie != nil {
		data := tcGetData(cookie)
		tcSetData(cookie, data[:min(len(data), int(g.rng(0, 16)))])
	}
	// NO_PERCPU_STATS (SKIP_HW/SKIP_SW must match the filter flags).
	g.bitfield32(tcArgField(arg, "TCA_ACT_FLAGS", "payload"), 0x1)
	g.bitfield32(tcArgField(arg, "TCA_ACT_HW_STATS", "payload"), 0x3) // IMMEDIATE, DELAYED
	optsArg := tcArgField(arg, "TCA_ACT_OPTIONS", "payload")
	if outer, ok := optsArg.(*GroupArg); ok && tcAttrArray(outer) == nil {
		// police options are array[array[police_policy]] (the inner arrays are
		// concatenated): keep a single inner list.
		if outer = g.resize(outer, 1); outer != nil && len(outer.Inner) == 1 {
			optsArg = outer.Inner[0]
		}
	}
	opts := tcAttrArray(optsArg)
	if opts == nil {
		return true
	}
	parms := func(name string) Arg {
		p := g.attrSet(opts, name)
		g.saneTcGen(p)
		return p
	}
	switch kind {
	case "gact":
		parms("TCA_GACT_PARMS")
		// TCA_GACT_PROB fails with EOPNOTSUPP without CONFIG_GACT_PROB.
		tcAttrDrop(opts, "TCA_GACT_PROB")
	case "mirred":
		p := parms("TCA_MIRRED_PARMS")
		tcSet(p, g.rng(1, 4), "eaction")
		tcSet(p, g.t.Ifindex, "ifindex")
	case "police":
		g.sanePolice(opts)
	case "skbedit":
		parms("TCA_SKBEDIT_PARMS")
		if ingress {
			tcAttrDrop(opts, "TCA_SKBEDIT_QUEUE_MAPPING")
		} else if v := tcAttrGet(opts, "TCA_SKBEDIT_QUEUE_MAPPING"); v != nil {
			tcSet(v, g.rng(0, 1))
		}
		if v := tcAttrGet(opts, "TCA_SKBEDIT_PTYPE"); v != nil {
			tcSet(v, g.rng(0, 3))
		}
		if len(opts.Inner) == 1 {
			tcSet(g.attrSet(opts, "TCA_SKBEDIT_MARK"), g.rng(0, 16))
		}
	case "pedit":
		tcAttrDrop(opts, "TCA_PEDIT_PARMS_EX", "TCA_PEDIT_KEYS_EX")
		p := g.attrSet(opts, "TCA_PEDIT_PARMS")
		g.saneTcGen(tcArgField(p, "sel"))
		g.resize(tcArgField(p, "sel", "keys"), 0)
		nkeys := g.rng(1, 4)
		tcSet(p, nkeys, "sel", "nkeys")
		if keys, ok := tcArgField(p, "keys").(*GroupArg); ok {
			for i, k := range keys.Inner {
				if uint64(i) >= nkeys {
					break
				}
				tcSet(k, g.rng(0, 64)&^3, "off")
				tcSet(k, 0, "offmask")
				tcSet(k, g.rng(0, 31), "shift")
				tcSet(k, g.pick(0, 0, 0xffffff00), "mask")
			}
		}
	case "csum", "connmark", "nat":
		parms(map[string]string{"csum": "TCA_CSUM_PARMS", "connmark": "TCA_CONNMARK_PARMS",
			"nat": "TCA_NAT_PARMS"}[kind])
	case "vlan":
		p := parms("TCA_VLAN_PARMS")
		act := g.rng(1, 3) // POP, PUSH, MODIFY
		tcSet(p, act, "v_action")
		if act != 1 {
			tcSet(g.attrSet(opts, "TCA_VLAN_PUSH_VLAN_ID"), g.rng(0, 4095))
		}
	case "tunnel_key":
		p := parms("TCA_TUNNEL_KEY_PARMS")
		if g.r.oneOf(4) {
			tcSet(p, 2, "t_action") // RELEASE
		} else {
			tcSet(p, 1, "t_action") // SET
			if g.r.oneOf(3) && tcAttrHas(opts, "TCA_TUNNEL_KEY_ENC_IPV6_SRC") {
				g.attrSet(opts, "TCA_TUNNEL_KEY_ENC_IPV6_SRC")
				g.attrSet(opts, "TCA_TUNNEL_KEY_ENC_IPV6_DST")
				tcAttrDrop(opts, "TCA_TUNNEL_KEY_ENC_IPV4_SRC", "TCA_TUNNEL_KEY_ENC_IPV4_DST")
			} else {
				g.attrSet(opts, "TCA_TUNNEL_KEY_ENC_IPV4_SRC")
				g.attrSet(opts, "TCA_TUNNEL_KEY_ENC_IPV4_DST")
			}
		}
	case "ct":
		if !ingress {
			return false
		}
		parms("TCA_CT_PARMS")
		tcAttrDrop(opts, "TCA_CT_NAT_IPV4_MIN", "TCA_CT_NAT_IPV4_MAX", "TCA_CT_NAT_IPV6_MIN",
			"TCA_CT_NAT_IPV6_MAX", "TCA_CT_NAT_PORT_MIN", "TCA_CT_NAT_PORT_MAX")
		if v := tcAttrGet(opts, "TCA_CT_ACTION"); v != nil {
			tcSet(v, g.pick(0, 1, 3, 4)) // COMMIT, COMMIT|FORCE, CLEAR
		}
		if tcAttrHas(opts, "TCA_CT_MARK") {
			g.attrSet(opts, "TCA_CT_MARK_MASK")
		}
		if tcAttrHas(opts, "TCA_CT_LABELS") {
			g.attrSet(opts, "TCA_CT_LABELS_MASK")
		}
	case "sample":
		parms("TCA_SAMPLE_PARMS")
		tcSet(g.attrSet(opts, "TCA_SAMPLE_RATE"), g.pick(1, g.rng(1, 1<<16)))
		tcSet(g.attrSet(opts, "TCA_SAMPLE_PSAMPLE_GROUP"), g.rng(0, 16))
	case "ctinfo":
		parms("TCA_CTINFO_ACT")
		if mask := tcAttrGet(opts, "TCA_CTINFO_PARMS_DSCP_MASK"); mask != nil {
			shift := g.rng(0, 26)
			tcSet(mask, 0x3f<<shift)
			if sm := tcAttrGet(opts, "TCA_CTINFO_PARMS_DSCP_STATEMASK"); sm != nil {
				tcSet(sm, tcGet(sm)&^(0x3f<<shift))
			}
		}
	case "mpls":
		p := parms("TCA_MPLS_PARMS")
		switch g.r.Intn(4) {
		case 0: // POP
			tcSet(p, 1, "m_action")
			tcAttrKeep(opts, "TCA_MPLS_PARMS")
			tcSet(g.attrSet(opts, "TCA_MPLS_PROTO"), g.pick(0x0800, 0x86dd, 0x8847))
		case 1: // PUSH
			tcSet(p, 2, "m_action")
			tcSet(g.attrSet(opts, "TCA_MPLS_LABEL"), g.rng(0, 0xfffff))
			if v := tcAttrGet(opts, "TCA_MPLS_PROTO"); v != nil {
				tcSet(v, g.pick(0x8847, 0x8848))
			}
		case 2: // MODIFY
			tcSet(p, 3, "m_action")
			tcAttrDrop(opts, "TCA_MPLS_PROTO")
		default: // DEC_TTL
			tcSet(p, 4, "m_action")
			tcAttrKeep(opts, "TCA_MPLS_PARMS")
		}
	case "simple":
		parms("TCA_DEF_PARMS")
		data := []byte("syz")
		data = append(data, byte('0'+g.r.Intn(10)), 0)
		tcSetData(g.attrSet(opts, "TCA_DEF_DATA"), data)
	case "skbmod":
		p := parms("TCA_SKBMOD_PARMS")
		tcSet(p, g.pick(0, 0, 8, 16), "flags") // SWAPMAC, ECN
		if tcGet(p, "flags") == 0 && !tcAttrHas(opts, "TCA_SKBMOD_DMAC") &&
			!tcAttrHas(opts, "TCA_SKBMOD_SMAC") && !tcAttrHas(opts, "TCA_SKBMOD_ETYPE") {
			g.attrSet(opts, "TCA_SKBMOD_DMAC")
		}
	case "ife":
		p := parms("TCA_IFE_PARMS")
		tcSet(p, g.rng(0, 1), "flags")
		if g.r.oneOf(2) {
			tcAttrDrop(opts, "TCA_IFE_METALST")
		}
	case "gate":
		g.saneGate(opts)
	case "bpf":
		parms("TCA_ACT_BPF_PARMS")
		g.saneBpf(opts, "TCA_ACT_BPF_OPS", "TCA_ACT_BPF_FD")
		if ops := tcAttrGet(opts, "TCA_ACT_BPF_OPS"); ops != nil {
			n := uint64(len(tcAttrArrayOf(ops)))
			tcSet(g.attrSet(opts, "TCA_ACT_BPF_OPS_LEN"), n)
		}
	}
	return true
}

// saneTcGen fixes the common tc_gen action parameters (index, control action).
func (g *tcGen) saneTcGen(p Arg) {
	gen := tcArgField(p, "tc_gen")
	if gen == nil {
		gen = p
	}
	if tcArgField(gen, "action") == nil {
		return
	}
	// Small indexes make actions shared between filters sometimes.
	tcSet(gen, g.pick(0, 0, 0, g.rng(1, 4)), "index")
	tcSet(gen, g.ctrlAction(true), "action")
}

func (g *tcGen) sanePolice(opts *GroupArg) {
	tcAttrDrop(opts, "TCA_POLICE_AVRATE", "TCA_POLICE_PEAKRATE")
	tbf := g.attrSet(opts, "TCA_POLICE_TBF")
	tcSet(tbf, g.pick(0, 0, 0, g.rng(1, 4)), "index")
	tcSet(tbf, g.ctrlAction(true), "action")
	tcSet(tbf, 0, "peakrate", "rate")
	if g.r.oneOf(5) {
		tcSet(tbf, 0, "rate", "rate")
		tcAttrDrop(opts, "TCA_POLICE_RATE")
	} else {
		g.ratespec(tcArgField(tbf, "rate"), g.rate())
		g.attrSet(opts, "TCA_POLICE_RATE")
	}
	tcSet(tbf, g.logRange(1, 1<<24), "burst")
	tcSet(tbf, g.pick(0, 1514, 65536, g.logRange(0, 1<<16)), "mtu")
	if v := tcAttrGet(opts, "TCA_POLICE_RESULT"); v != nil {
		tcSet(v, g.ctrlAction(false))
	}
}

func (g *tcGen) saneGate(opts *GroupArg) {
	g.saneTcGen(g.attrSet(opts, "TCA_GATE_PARMS"))
	if v := tcAttrGet(opts, "TCA_GATE_CLOCKID"); v != nil {
		tcSet(v, g.pick(0, 1, 7, 11)) // REALTIME, MONOTONIC, BOOTTIME, TAI
	}
	if v := tcAttrGet(opts, "TCA_GATE_FLAGS"); v != nil {
		tcSet(v, 0)
	}
	list := tcAttrArray(g.attrSet(opts, "TCA_GATE_ENTRY_LIST"))
	if list == nil {
		// The list is an array of nested entries.
		arr, ok := tcAttrGet(opts, "TCA_GATE_ENTRY_LIST").(*GroupArg)
		if !ok {
			return
		}
		g.resize(arr, int(g.rng(1, 4)))
		for _, e := range arr.Inner {
			entry := tcAttrArray(tcAttrPayload(e))
			if entry == nil {
				continue
			}
			tcSet(g.attrSet(entry, "TCA_GATE_ENTRY_INTERVAL"), g.logRange(1, 1<<30))
			if v := tcAttrGet(entry, "TCA_GATE_ENTRY_IPV"); v != nil {
				tcSet(v, uint64(int64(g.rng(0, 8))-1)&0xffffffff)
			}
		}
	}
	if v := tcAttrGet(opts, "TCA_GATE_CYCLE_TIME"); v != nil {
		tcSet(v, g.pick(0, g.logRange(1, 1<<32)))
	}
	if v := tcAttrGet(opts, "TCA_GATE_BASE_TIME"); v != nil {
		tcSet(v, g.logRange(0, 1<<40))
	}
}
