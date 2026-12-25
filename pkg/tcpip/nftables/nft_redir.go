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
	"encoding/binary"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// redirOp redirects packets to a local address, optionally changing the port.
// See net/netfilter/nft_redir.c and net/netfilter/nf_nat_redirect.c.
//
// +stateify savable
type redirOp struct {
	min, max int // Port register offsets, or -1 to keep the destination port.
}

var redirPolicy = []NlaPolicy{
	linux.NFTA_REDIR_REG_PROTO_MIN: {nlaType: linux.NLA_BE32, validator: AttrMaxValidator[uint32](255)},
	linux.NFTA_REDIR_REG_PROTO_MAX: {nlaType: linux.NLA_BE32, validator: AttrMaxValidator[uint32](255)},
	linux.NFTA_REDIR_FLAGS:         {nlaType: linux.NLA_BE32, validator: AttrMaskValidator[uint32](linux.NF_NAT_RANGE_PROTO_SPECIFIED)},
}

func initRedirOp(tab *Table, info ExprInfo) (*redirOp, *syserr.AnnotatedError) {
	switch tab.GetAddressFamily() {
	case stack.IP, stack.IP6, stack.Inet:
	default:
		return nil, syserr.NewAnnotatedError(syserr.ErrNotSupported, "unsupported redir address family")
	}
	attrs, err := NfParseWithOpts(info.ExprData, &NfParseOpts{Policy: redirPolicy})
	if err != nil {
		return nil, err
	}
	min, hasMin := AttrNetToHost[uint32](linux.NFTA_REDIR_REG_PROTO_MIN, attrs)
	max, hasMax := AttrNetToHost[uint32](linux.NFTA_REDIR_REG_PROTO_MAX, attrs)
	flags, _ := AttrNetToHost[uint32](linux.NFTA_REDIR_FLAGS, attrs)
	if !hasMin {
		if hasMax || flags != 0 {
			return nil, syserr.NewAnnotatedError(syserr.ErrInvalidArgument, "redir requires a minimum port register")
		}
		return &redirOp{-1, -1}, nil
	}
	lo, err := regNumToIdx(uint8(min), linux.SizeOfNfConntrackManProto)
	if err != nil {
		return nil, err
	}
	hi := lo
	if hasMax {
		hi, err = regNumToIdx(uint8(max), linux.SizeOfNfConntrackManProto)
		if err != nil {
			return nil, err
		}
	}
	return &redirOp{lo, hi}, nil
}

func (op *redirOp) checkCompatibility(ctx *opCompatCtx) *syserr.AnnotatedError {
	return checkRedirect(ctx)
}

func checkRedirect(ctx *opCompatCtx) *syserr.AnnotatedError {
	if ctx.chain.IsBaseChain() {
		bc := ctx.chain.baseChainInfo
		if bc.BcType != BaseChainTypeNat || (bc.Hook != stack.NFOutput && bc.Hook != stack.NFPrerouting) {
			return syserr.NewAnnotatedError(syserr.ErrNotSupported, "redir requires a NAT output or prerouting chain")
		}
	}
	return nil
}

func (op *redirOp) evaluate(regs *registerSet, ctx opEvalCtx) {
	ports := stack.PortOrIdentRange{Size: 1}
	if op.min >= 0 {
		lo := binary.BigEndian.Uint16(regs.data[op.min:])
		hi := binary.BigEndian.Uint16(regs.data[op.max:])
		if hi < lo {
			regs.verdict.Code = VC(linux.NF_DROP)
			return
		}
		ports = stack.PortOrIdentRange{Start: lo, Size: uint32(hi-lo) + 1}
	}
	redirect(regs, ctx, ports, op.min >= 0)
}

// redirect applies the address and port mapping for native and xtables rules.
func redirect(regs *registerSet, ctx opEvalCtx, ports stack.PortOrIdentRange, changePort bool) {
	regs.verdict.Code = VC(linux.NF_DROP)
	pkt := ctx.pkt
	addr := header.IPv4Loopback
	switch ctx.hook {
	case stack.NFOutput:
		if pkt.NetworkProtocolNumber == header.IPv6ProtocolNumber {
			addr = header.IPv6Loopback
		}
	case stack.NFPrerouting:
		if ctx.nftState.stack == nil {
			return
		}
		main, err := ctx.nftState.stack.GetMainNICAddress(pkt.InputNICID, pkt.NetworkProtocolNumber)
		if err != nil || main.Address.Len() == 0 {
			return
		}
		addr = main.Address
	default:
		return
	}
	if pkt.ConfigureNAT(ports, addr, stack.DNAT, changePort, true) {
		regs.verdict.Code = VC(linux.NF_ACCEPT)
	}
}

func (op *redirOp) GetExprName() string                        { return OpTypeRedir.String() }
func (op *redirOp) deepCopy() operation                        { c := *op; return &c }
func (op *redirOp) updateReferences(*Table, *Table, operation) {}
func (op *redirOp) destroy()                                   {}

func (op *redirOp) Dump() ([]byte, *syserr.AnnotatedError) {
	msg := &nlmsg.Message{}
	if op.min >= 0 {
		msg.PutAttr(linux.NFTA_REDIR_REG_PROTO_MIN, formatRegIdxForDump(op.min))
		msg.PutAttr(linux.NFTA_REDIR_REG_PROTO_MAX, formatRegIdxForDump(op.max))
		msg.PutAttr(linux.NFTA_REDIR_FLAGS, nlmsg.PutU32(linux.NF_NAT_RANGE_PROTO_SPECIFIED))
	}
	return msg.Buffer(), nil
}
