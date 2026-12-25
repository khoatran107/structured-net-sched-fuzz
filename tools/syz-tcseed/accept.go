// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Export of seed programs in the format of tools/syz-tcaccept (msgs.bin for tcreplay,
// meta.json for "syz-tcaccept report"). The message extraction mirrors syz-tcaccept.

package main

import (
	"fmt"
	"strings"

	"github.com/google/syzkaller/prog"
)

// acceptMeta, acceptProgMeta and acceptMsgMeta match Meta/ProgMeta/MsgMeta of syz-tcaccept.
type acceptMeta struct {
	Progs []acceptProgMeta
}

type acceptProgMeta struct {
	Tree string
	Msgs []acceptMsgMeta
}

type acceptMsgMeta struct {
	Call    int
	Role    string
	Kind    string
	Root    bool
	Actions []string `json:",omitempty"`
	Dep     int
}

func acceptProg(target *prog.Target, p *prog.Prog, t *prog.TCTree, origins []prog.TCCallOrigin) (acceptProgMeta, [][]byte) {
	pm := acceptProgMeta{Tree: t.String()}
	msgs := extractMessages(target, p)
	index := make(map[any]int)
	for ci, o := range origins {
		if o.Node == nil && o.Filter == nil {
			continue
		}
		mm := acceptMsgMeta{Call: ci, Dep: -1}
		var dep *prog.TCNode
		if o.Node != nil {
			mm.Role = o.Node.Role.String()
			mm.Kind = o.Node.Kind
			mm.Root = o.Node.Parent == nil
			index[o.Node] = len(pm.Msgs)
			dep = o.Node.Parent
		} else {
			mm.Role = "filter"
			mm.Kind = o.Filter.Kind
			for _, a := range o.Filter.Actions {
				mm.Actions = append(mm.Actions, a.Kind)
			}
			dep = o.Filter.Owner
		}
		for dep != nil && dep.Implicit {
			dep = dep.Parent
		}
		if dep != nil {
			mm.Dep = index[dep]
		}
		pm.Msgs = append(pm.Msgs, mm)
	}
	if len(msgs) != len(pm.Msgs) {
		check(fmt.Errorf("%v messages, %v origins", len(msgs), len(pm.Msgs)))
	}
	return pm, msgs
}

// extractMessages simulates the executor's copyin of every sendmsg call and
// returns the netlink message bytes (the single iovec) of each sendmsg.
func extractMessages(target *prog.Target, p *prog.Prog) [][]byte {
	data, err := p.SerializeForExec()
	check(err)
	ep, err := target.DeserializeExec(data, nil)
	check(err)
	mem := make(map[uint64]byte)
	var res [][]byte
	for _, c := range ep.Calls {
		for _, ci := range c.Copyin {
			copyin(mem, ci.Addr, ci.Arg)
		}
		// Tree calls are sendmsg$nl_route_sched or syz_tc_nl (same arguments).
		if !strings.HasPrefix(c.Meta.Name, "sendmsg") && c.Meta.Name != "syz_tc_nl" {
			continue
		}
		msghdr := c.Args[1].(prog.ExecArgConst).Value
		iov := read64(mem, msghdr+16)
		base, size := read64(mem, iov), read64(mem, iov+8)
		buf := make([]byte, size)
		for i := range buf {
			buf[i] = mem[base+uint64(i)]
		}
		res = append(res, buf)
	}
	return res
}

func read64(mem map[uint64]byte, addr uint64) uint64 {
	var v uint64
	for i := 0; i < 8; i++ {
		v |= uint64(mem[addr+uint64(i)]) << (8 * i)
	}
	return v
}

func copyin(mem map[uint64]byte, addr uint64, arg prog.ExecArg) {
	switch a := arg.(type) {
	case prog.ExecArgConst:
		val := a.Value
		if a.Format != prog.FormatNative && a.Format != prog.FormatBigEndian {
			check(fmt.Errorf("unsupported format %v", a.Format))
		}
		size := a.Size
		if a.Format == prog.FormatBigEndian {
			val = swap(val, size)
		}
		if a.BitfieldLength != 0 {
			old := uint64(0)
			for i := uint64(0); i < size; i++ {
				old |= uint64(mem[addr+i]) << (8 * i)
			}
			if a.Format == prog.FormatBigEndian {
				old = swap(old, size)
				val = swap(val, size)
			}
			mask := (uint64(1)<<a.BitfieldLength - 1) << a.BitfieldOffset
			val = old&^mask | (val<<a.BitfieldOffset)&mask
			if a.Format == prog.FormatBigEndian {
				val = swap(val, size)
			}
		}
		for i := uint64(0); i < size; i++ {
			mem[addr+i] = byte(val >> (8 * i))
		}
	case prog.ExecArgResult:
		for i := uint64(0); i < a.Size; i++ {
			mem[addr+i] = byte(a.Default >> (8 * i))
		}
	case prog.ExecArgData:
		for i, b := range a.Data {
			mem[addr+uint64(i)] = b
		}
	default:
		check(fmt.Errorf("unsupported copyin %#v", arg))
	}
}

func swap(v, size uint64) uint64 {
	var r uint64
	for i := uint64(0); i < size; i++ {
		r = r<<8 | (v>>(8*i))&0xff
	}
	return r
}
