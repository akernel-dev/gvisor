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

package netfilter

import (
	"fmt"
	"net/netip"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/marshal"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	matcherNameAddrtype = "addrtype"
	matcherNameAddrType = matcherNameAddrtype
	addrTypeRevision    = 1
)

// supportedIPv4AddrTypes are the IPv4 types that can be classified without a
// routing table lookup. Linux also accepts the FIB route types (ANYCAST,
// BLACKHOLE, UNREACHABLE, PROHIBIT, THROW, NAT, XRESOLVE); they are rejected
// because they are not implemented.
const supportedIPv4AddrTypes = linux.XT_ADDRTYPE_UNSPEC |
	linux.XT_ADDRTYPE_UNICAST |
	linux.XT_ADDRTYPE_LOCAL |
	linux.XT_ADDRTYPE_BROADCAST |
	linux.XT_ADDRTYPE_MULTICAST

// supportedIPv6AddrTypes are the IPv6 types that are implemented. Linux
// rejects BROADCAST, BLACKHOLE and PROHIBIT and above for IPv6
// (addrtype_mt_checkentry_v1). It accepts ANYCAST and UNREACHABLE, which need
// a route lookup and are rejected because they are not implemented.
const supportedIPv6AddrTypes = linux.XT_ADDRTYPE_UNSPEC |
	linux.XT_ADDRTYPE_UNICAST |
	linux.XT_ADDRTYPE_LOCAL |
	linux.XT_ADDRTYPE_MULTICAST

const supportedAddrTypeFlags = linux.XT_ADDRTYPE_INVERT_SOURCE |
	linux.XT_ADDRTYPE_INVERT_DEST |
	linux.XT_ADDRTYPE_LIMIT_IFACE_IN |
	linux.XT_ADDRTYPE_LIMIT_IFACE_OUT

func init() {
	registerMatchMaker(addrtypeMarshaler{rev: 0})
	registerMatchMaker(addrtypeMarshaler{rev: 1})
}

// addrtypeMarshaler implements matchMaker for the "addrtype" match (revisions 0 and 1).
type addrtypeMarshaler struct {
	rev uint8
}

func (addrtypeMarshaler) name() string       { return matcherNameAddrtype }
func (am addrtypeMarshaler) revision() uint8 { return am.rev }

func (am addrtypeMarshaler) marshal(m matcher) []byte {
	a := m.(*AddrtypeMatcher)
	var data []byte
	if am.rev == 0 {
		info := linux.XTAddrtypeInfo{
			Source:       a.source,
			Dest:         a.dest,
			InvertSource: a.invertSource,
			InvertDest:   a.invertDest,
		}
		data = marshal.Marshal(&info)
	} else {
		info := linux.XTAddrtypeInfoV1{
			Source: a.source,
			Dest:   a.dest,
			Flags:  a.flags,
		}
		data = marshal.Marshal(&info)
	}
	buf := marshalEntryMatch(matcherNameAddrtype, data)
	var entry linux.XTEntryMatch
	entry.UnmarshalBytes(buf)
	entry.Revision = am.rev
	entry.MarshalBytes(buf)
	return buf
}

// unmarshal implements matchMaker.unmarshal, following
// addrtype_mt_checkentry_v0 and addrtype_mt_checkentry_v1 in
// net/netfilter/xt_addrtype.c.
func (am addrtypeMarshaler) unmarshal(_ IDMapper, stk *stack.Stack, buf []byte, filter stack.IPHeaderFilter) (stack.Matcher, error) {
	netProto := filter.NetworkProtocol()
	a := &AddrtypeMatcher{
		stack:    stk,
		netProto: netProto,
		rev:      am.rev,
	}
	switch am.rev {
	case 0:
		// Revision 0 is IPv4-only in Linux.
		if netProto != header.IPv4ProtocolNumber {
			return nil, fmt.Errorf("addrtype revision 0 supports IPv4 only")
		}
		var info linux.XTAddrtypeInfo
		if len(buf) != 16 {
			return nil, fmt.Errorf("invalid aligned addrtype revision 0 size: %d", len(buf))
		}
		info.UnmarshalUnsafe(buf)
		if (info.Source|info.Dest)&^supportedIPv4AddrTypes != 0 {
			return nil, fmt.Errorf("addrtype: unsupported IPv4 address types (source=0x%x, dest=0x%x)", info.Source, info.Dest)
		}
		a.source, a.dest = info.Source, info.Dest
		a.invertSource, a.invertDest = info.InvertSource, info.InvertDest
	case 1:
		// Linux xt_check_match requires the exact match size.
		if len(buf) != linux.SizeOfXTAddrtypeInfoV1 {
			return nil, fmt.Errorf("addrtype: match size %d, want %d", len(buf), linux.SizeOfXTAddrtypeInfoV1)
		}
		var info linux.XTAddrtypeInfoV1
		info.UnmarshalUnsafe(buf)
		if info.Flags&^supportedAddrTypeFlags != 0 {
			return nil, fmt.Errorf("addrtype: unsupported flags 0x%x", info.Flags)
		}
		if info.Flags&linux.XT_ADDRTYPE_LIMIT_IFACE_IN != 0 && info.Flags&linux.XT_ADDRTYPE_LIMIT_IFACE_OUT != 0 {
			return nil, fmt.Errorf("addrtype cannot limit both input and output interfaces")
		}
		supported := uint16(supportedIPv4AddrTypes)
		if netProto == header.IPv6ProtocolNumber {
			if info.Flags&(linux.XT_ADDRTYPE_LIMIT_IFACE_IN|linux.XT_ADDRTYPE_LIMIT_IFACE_OUT) != 0 {
				return nil, fmt.Errorf("addrtype: IPv6 interface limits are not implemented")
			}
			supported = supportedIPv6AddrTypes
		}
		if (info.Source|info.Dest)&^supported != 0 {
			return nil, fmt.Errorf("addrtype: unsupported address types for network protocol %d (source=0x%x, dest=0x%x)", netProto, info.Source, info.Dest)
		}
		a.source, a.dest, a.flags = info.Source, info.Dest, info.Flags
		if info.Flags&linux.XT_ADDRTYPE_INVERT_SOURCE != 0 {
			a.invertSource = 1
		}
		if info.Flags&linux.XT_ADDRTYPE_INVERT_DEST != 0 {
			a.invertDest = 1
		}
	default:
		return nil, fmt.Errorf("unsupported addrtype revision %d", am.rev)
	}
	return a, nil
}

// AddrtypeMatcher matches on the address type of the packet's source and
// destination addresses for IPv4 (revisions 0 and 1) and IPv6 (revision 1).
// The stack is the network namespace that owns the table, not the namespace
// of the process which installed it. It is serialized with the rules.
//
// +stateify savable
type AddrtypeMatcher struct {
	stack        *stack.Stack
	netProto     tcpip.NetworkProtocolNumber
	rev          uint8
	source       uint16
	dest         uint16
	flags        uint32
	invertSource uint32
	invertDest   uint32
}

func (*AddrtypeMatcher) name() string      { return matcherNameAddrtype }
func (a *AddrtypeMatcher) revision() uint8 { return a.rev }

func (a *AddrtypeMatcher) supportsHook(hook stack.Hook) bool {
	if a.flags&linux.XT_ADDRTYPE_LIMIT_IFACE_IN != 0 && (hook == stack.Output || hook == stack.Postrouting) {
		return false
	}
	if a.flags&linux.XT_ADDRTYPE_LIMIT_IFACE_OUT != 0 && (hook == stack.Prerouting || hook == stack.Input) {
		return false
	}
	return true
}

// Match implements stack.Matcher.Match, following addrtype_mt_v0 and
// addrtype_mt_v1. A side whose type mask is 0 is not checked.
func (a *AddrtypeMatcher) Match(_ stack.Hook, pkt *stack.PacketBuffer, input, output string) (bool, bool) {
	if a.stack == nil {
		return false, true
	}
	if a.netProto != 0 && pkt.NetworkProtocolNumber != a.netProto {
		return false, true
	}
	src, dst, ok := addrsFromPacket(pkt)
	if !ok {
		return false, false
	}
	var iface string
	if a.flags&linux.XT_ADDRTYPE_LIMIT_IFACE_IN != 0 {
		iface = input
	}
	if a.flags&linux.XT_ADDRTYPE_LIMIT_IFACE_OUT != 0 {
		iface = output
	}
	if pkt.NetworkProtocolNumber == header.IPv6ProtocolNumber {
		if a.source != 0 && a.matchTypeIPv6(src, a.source) == (a.flags&linux.XT_ADDRTYPE_INVERT_SOURCE != 0) {
			return false, false
		}
		if a.dest != 0 && a.matchTypeIPv6(dst, a.dest) == (a.flags&linux.XT_ADDRTYPE_INVERT_DEST != 0) {
			return false, false
		}
		return true, false
	}
	// Revision 0 used a uint32 XOR rather than a boolean inversion. Preserve
	// those ABI semantics even for callers passing values other than 0 or 1.
	matches := func(addr netip.Addr, mask uint16, invert uint32) bool {
		if mask == 0 {
			return true
		}
		var value uint32
		if a.ipv4AddrType(addr, iface)&mask != 0 {
			value = 1
		}
		return value^invert != 0
	}
	return matches(src, a.source, a.invertSource) && matches(dst, a.dest, a.invertDest), false
}

// ipv4AddrType classifies addr like Linux inet_dev_addr_type, which looks addr
// up in the local routing table.
func (a *AddrtypeMatcher) ipv4AddrType(addr netip.Addr, iface string) uint16 {
	if !addr.Is4() {
		return linux.XT_ADDRTYPE_UNICAST
	}
	// ipv4_is_zeronet and ipv4_is_lbcast.
	if addr.As4()[0] == 0 || addr == header.IPv4Broadcast {
		return linux.XT_ADDRTYPE_BROADCAST
	}
	if header.IsV4MulticastAddress(addr) {
		return linux.XT_ADDRTYPE_MULTICAST
	}
	// ClassifyLocalIPv4Address checks assigned addresses without spoofing
	// and optionally scopes the lookup to iface. When iface is empty, the
	// /32 subnet broadcast route wins over the 127.0.0.0/8 local shortcut.
	local, broadcast := a.stack.ClassifyLocalIPv4Address(addr, iface)
	if local {
		return linux.XT_ADDRTYPE_LOCAL
	}
	if broadcast {
		return linux.XT_ADDRTYPE_BROADCAST
	}
	if iface == "" && header.IsV4LoopbackAddress(addr) {
		return linux.XT_ADDRTYPE_LOCAL
	}
	return linux.XT_ADDRTYPE_UNICAST
}

// matchTypeIPv6 implements Linux match_type6. Each of MULTICAST, UNICAST and
// UNSPEC in mask is a separate requirement on addr; LOCAL then requires addr
// to be local.
func (a *AddrtypeMatcher) matchTypeIPv6(addr netip.Addr, mask uint16) bool {
	if !addr.Is6() {
		return false
	}
	multicast := header.IsV6MulticastAddress(addr)
	unspecified := addr == header.IPv6Any
	// ipv6_addr_type reports every address except multicast, unspecified and
	// IPv4-mapped as unicast.
	unicast := !multicast && !unspecified && !header.IsV4MappedAddress(addr)

	if mask&linux.XT_ADDRTYPE_MULTICAST != 0 && !multicast {
		return false
	}
	if mask&linux.XT_ADDRTYPE_UNICAST != 0 && !unicast {
		return false
	}
	if mask&linux.XT_ADDRTYPE_UNSPEC != 0 && !unspecified {
		return false
	}
	if mask&linux.XT_ADDRTYPE_LOCAL != 0 {
		return addr == header.IPv6Loopback || a.stack.CheckLocalAddress(0, header.IPv6ProtocolNumber, addr) != 0
	}
	return true
}

func addrsFromPacket(pkt *stack.PacketBuffer) (src, dst netip.Addr, ok bool) {
	switch pkt.NetworkProtocolNumber {
	case header.IPv4ProtocolNumber:
		hdr := header.IPv4(pkt.NetworkHeader().Slice())
		if len(hdr) < header.IPv4MinimumSize {
			return netip.Addr{}, netip.Addr{}, false
		}
		return hdr.SourceAddress(), hdr.DestinationAddress(), true
	case header.IPv6ProtocolNumber:
		hdr := header.IPv6(pkt.NetworkHeader().Slice())
		if len(hdr) < header.IPv6MinimumSize {
			return netip.Addr{}, netip.Addr{}, false
		}
		return hdr.SourceAddress(), hdr.DestinationAddress(), true
	default:
		return netip.Addr{}, netip.Addr{}, false
	}
}
