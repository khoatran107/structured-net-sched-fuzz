// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package fuzzer

import (
	"testing"

	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/sys/targets"
	"github.com/stretchr/testify/assert"
)

func TestSetCallResults(t *testing.T) {
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64Fuzz)
	assert.NoError(t, err)
	p, err := target.Deserialize([]byte("test()\ntest()\ntest()\n"), prog.NonStrict)
	assert.NoError(t, err)
	info := &flatrpc.ProgInfo{Calls: []*flatrpc.CallInfo{
		{Flags: flatrpc.CallFlagExecuted | flatrpc.CallFlagFinished, Error: 0},
		{Flags: flatrpc.CallFlagExecuted | flatrpc.CallFlagFinished, Error: 22},
		{Flags: 0, Error: 22}, // not executed: unknown
	}}
	setCallResults(p, info)
	assert.Equal(t, &prog.CallResult{Errno: 0}, p.Calls[0].Result)
	assert.Equal(t, &prog.CallResult{Errno: 22}, p.Calls[1].Result)
	assert.Nil(t, p.Calls[2].Result)
	// Results are copied by Clone, but not serialized.
	p1 := p.Clone()
	assert.Equal(t, int32(22), p1.Calls[1].Result.Errno)
	p2, err := target.Deserialize(p.Serialize(), prog.NonStrict)
	assert.NoError(t, err)
	assert.Nil(t, p2.Calls[1].Result)
	// A mismatching number of calls is ignored.
	setCallResults(p2, &flatrpc.ProgInfo{Calls: info.Calls[:2]})
	assert.Nil(t, p2.Calls[0].Result)
	assert.Equal(t, int32(42), callResult(42).Errno)
	assert.Equal(t, int32(-1), callResult(-1).Errno)
	assert.Equal(t, int32(1000), callResult(1000).Errno)
}
