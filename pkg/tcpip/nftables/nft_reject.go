// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package nftables

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// rejectOp implements the default port-unreachable rejection in ip, ip6 and
// inet tables. Other responses must be rejected at rule installation time.
//
// +stateify savable
type rejectOp struct {
	kind uint32
	code uint8
}

var rejectPolicy = []NlaPolicy{
	linux.NFTA_REJECT_TYPE:      {nlaType: linux.NLA_BE32},
	linux.NFTA_REJECT_ICMP_CODE: {nlaType: linux.NLA_U8},
}

func initRejectOp(tab *Table, info ExprInfo) (*rejectOp, *syserr.AnnotatedError) {
	attrs, err := NfParseWithOpts(info.ExprData, &NfParseOpts{Policy: rejectPolicy})
	if err != nil {
		return nil, err
	}
	kind, ok := AttrNetToHost[uint32](linux.NFTA_REJECT_TYPE, attrs)
	if !ok {
		return nil, syserr.NewAnnotatedError(syserr.ErrInvalidArgument, "missing reject type")
	}
	code, ok := AttrNetToHost[uint8](linux.NFTA_REJECT_ICMP_CODE, attrs)
	if !ok {
		return nil, syserr.NewAnnotatedError(syserr.ErrInvalidArgument, "missing reject code")
	}
	switch tab.GetAddressFamily() {
	case stack.IP:
		if kind == linux.NFT_REJECT_ICMP_UNREACH && code == uint8(header.ICMPv4PortUnreachable) {
			return &rejectOp{kind, code}, nil
		}
	case stack.IP6:
		if kind == linux.NFT_REJECT_ICMP_UNREACH && code == uint8(header.ICMPv6PortUnreachable) {
			return &rejectOp{kind, code}, nil
		}
	case stack.Inet:
		if kind == linux.NFT_REJECT_ICMPX_UNREACH && code == linux.NFT_REJECT_ICMPX_PORT_UNREACH {
			return &rejectOp{kind, code}, nil
		}
	}
	return nil, syserr.NewAnnotatedError(syserr.ErrNotSupported, "unsupported reject response")
}

// rejectHook maps the hooks that support ICMP port-unreachable.
func rejectHook(h stack.NFHook) (stack.Hook, bool) {
	switch h {
	case stack.NFPrerouting:
		return stack.Prerouting, true
	case stack.NFInput:
		return stack.Input, true
	case stack.NFOutput:
		return stack.Output, true
	case stack.NFForward:
		return stack.Forward, true
	default:
		return 0, false
	}
}

func (op *rejectOp) checkCompatibility(ctx *opCompatCtx) *syserr.AnnotatedError {
	if ctx.chain.IsBaseChain() {
		if _, ok := rejectHook(ctx.chain.baseChainInfo.Hook); !ok {
			return syserr.NewAnnotatedError(syserr.ErrNotSupported, "unsupported hook for reject")
		}
	}
	return nil
}

func (op *rejectOp) evaluate(regs *registerSet, ctx opEvalCtx) {
	regs.verdict.Code = VC(linux.NF_DROP)
	hook, ok := rejectHook(ctx.hook)
	if !ok || ctx.nftState.stack == nil {
		return
	}
	pkt := ctx.pkt
	proto := ctx.nftState.stack.NetworkProtocolInstance(pkt.NetworkProtocolNumber)
	switch p := proto.(type) {
	case stack.RejectIPv4WithHandler:
		_ = p.SendRejectionError(pkt, stack.RejectIPv4WithICMPPortUnreachable, hook)
	case stack.RejectIPv6WithHandler:
		_ = p.SendRejectionError(pkt, stack.RejectIPv6WithICMPPortUnreachable, hook)
	}
}

func (op *rejectOp) GetExprName() string                        { return OpTypeReject.String() }
func (op *rejectOp) deepCopy() operation                        { c := *op; return &c }
func (op *rejectOp) updateReferences(*Table, *Table, operation) {}
func (op *rejectOp) destroy()                                   {}
func (op *rejectOp) Dump() ([]byte, *syserr.AnnotatedError) {
	msg := &nlmsg.Message{}
	msg.PutAttr(linux.NFTA_REJECT_TYPE, nlmsg.PutU32(op.kind))
	msg.PutAttr(linux.NFTA_REJECT_ICMP_CODE, nlmsg.PutU8(op.code))
	return msg.Buffer(), nil
}
