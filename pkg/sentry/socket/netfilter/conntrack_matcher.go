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

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	matcherNameConntrack = "conntrack"
	conntrackMaxRevision = 3
)

// supportedConntrackStateFlags are the XT_CONNTRACK_* flags for --ctstate.
const supportedConntrackStateFlags = linux.XT_CONNTRACK_STATE | linux.XT_CONNTRACK_STATE_ALIAS

// supportedMatchFlags contains the XT_CONNTRACK_* flags supported by this matcher.
// Both --ctstate and --ctdir are evaluated; other sub-matches (--ctproto,
// --ctorigsrc, etc.) are rejected during unmarshal so callers do not silently
// assume they filter.
const supportedMatchFlags = supportedConntrackStateFlags | linux.XT_CONNTRACK_DIRECTION

// supportedConntrackStates are the XT_CONNTRACK_STATE_* bits supported by --ctstate.
const supportedConntrackStates = linux.XT_CONNTRACK_STATE_INVALID |
	linux.XT_CONNTRACK_STATE_NEW |
	linux.XT_CONNTRACK_STATE_ESTABLISHED |
	linux.XT_CONNTRACK_STATE_RELATED |
	linux.XT_CONNTRACK_STATE_DNAT |
	linux.XT_CONNTRACK_STATE_SNAT

// revisionOffset is the byte offset of the Revision field within a marshalled
// struct xt_entry_match (u16 match_size + [XT_EXTENSION_MAXNAMELEN]byte name +
// u8 revision). It is the last byte of the fixed-size header.
const revisionOffset = linux.SizeOfXTEntryMatch - 1

func init() {
	// iptables (xt_conntrack.so) negotiates the highest revision the kernel
	// reports; kube-proxy's and Docker's iptables builds use revision 3.
	// Register 1, 2 and 3 so negotiation succeeds regardless of userspace version.
	registerMatchMaker(conntrackMarshaler{rev: 1})
	registerMatchMaker(conntrackMarshaler{rev: 2})
	registerMatchMaker(conntrackMarshaler{rev: 3})
}

// conntrackMarshaler implements matchMaker for the "conntrack" match.
// --ctstate and --ctdir are interpreted; the parsed rule bytes are retained
// verbatim so that iptables-save round-trips cleanly.
type conntrackMarshaler struct {
	rev uint8
}

// name implements matchMaker.name.
func (conntrackMarshaler) name() string {
	return matcherNameConntrack
}

// revision implements matchMaker.revision.
func (c conntrackMarshaler) revision() uint8 {
	return c.rev
}

// marshal implements matchMaker.marshal.
func (c conntrackMarshaler) marshal(mr matcher) []byte {
	m := mr.(*ConntrackMatcher)
	buf := marshalEntryMatch(matcherNameConntrack, m.raw)
	// marshalEntryMatch leaves Revision at 0; stamp the real revision so that
	// iptables-save reads the match back with the revision it negotiated.
	if len(buf) > revisionOffset {
		buf[revisionOffset] = m.rev
	}
	return buf
}

// unmarshal implements matchMaker.unmarshal. The xt_conntrack_mtinfo struct
// layout differs across revisions (rev1 has a u8 StateMask; rev2/3 widen it to
// u16 and add fields), so parse with the matching ABI struct.
func (c conntrackMarshaler) unmarshal(_ IDMapper, _ *stack.Stack, buf []byte, _ stack.IPHeaderFilter) (stack.Matcher, error) {
	m := &ConntrackMatcher{rev: c.rev}
	var size int
	switch c.rev {
	case 1:
		var mt linux.XTConntrackMtinfo
		size = mt.SizeBytes()
		if len(buf) < size || len(buf) > (size+7)&^7 {
			return nil, fmt.Errorf("conntrack rev1: invalid buf size: %d", len(buf))
		}
		mt.UnmarshalBytes(buf[:size])
		m.matchFlags, m.invertFlags, m.stateMask = mt.MatchFlags, mt.InvertFlags, uint16(mt.StateMask)
	case 2:
		var mt linux.XTConntrackMtinfo2
		size = mt.SizeBytes()
		if len(buf) < size || len(buf) > (size+7)&^7 {
			return nil, fmt.Errorf("conntrack rev2: invalid buf size: %d", len(buf))
		}
		mt.UnmarshalBytes(buf[:size])
		m.matchFlags, m.invertFlags, m.stateMask = mt.MatchFlags, mt.InvertFlags, mt.StateMask
	case 3:
		var mt linux.XTConntrackMtinfo3
		size = mt.SizeBytes()
		if len(buf) < size || len(buf) > (size+7)&^7 {
			return nil, fmt.Errorf("conntrack rev3: invalid buf size: %d", len(buf))
		}
		mt.UnmarshalBytes(buf[:size])
		m.matchFlags, m.invertFlags, m.stateMask = mt.MatchFlags, mt.InvertFlags, mt.StateMask
	default:
		return nil, fmt.Errorf("conntrack: unsupported revision %d", c.rev)
	}
	if m.matchFlags&^supportedMatchFlags != 0 || m.invertFlags&^supportedMatchFlags != 0 {
		return nil, fmt.Errorf("conntrack rev%d: unsupported match/invert flags (match=0x%x, invert=0x%x); only --ctstate and --ctdir are supported", c.rev, m.matchFlags, m.invertFlags)
	}
	if m.matchFlags&supportedConntrackStateFlags != 0 && m.stateMask&^supportedConntrackStates != 0 {
		return nil, fmt.Errorf("conntrack rev%d: unsupported state mask 0x%x", c.rev, m.stateMask)
	}
	m.raw = append([]byte(nil), buf[:size]...)
	return m, nil
}

// ConntrackMatcher matches on the connection-tracking --ctstate and --ctdir of
// a packet.
//
// +stateify savable
type ConntrackMatcher struct {
	rev         uint8
	matchFlags  uint16
	invertFlags uint16
	stateMask   uint16
	raw         []byte
}

// name implements matcher.name.
func (*ConntrackMatcher) name() string {
	return matcherNameConntrack
}

// revision implements matcher.revision.
func (m *ConntrackMatcher) revision() uint8 {
	return m.rev
}

// Match implements stack.Matcher.Match for --ctstate and --ctdir.
func (m *ConntrackMatcher) Match(_ stack.Hook, pkt *stack.PacketBuffer, _, _ string) (bool, bool) {
	if m.matchFlags&supportedConntrackStateFlags != 0 {
		matched := packetCtStateBits(pkt)&m.stateMask != 0
		if m.invertFlags&supportedConntrackStateFlags != 0 {
			matched = !matched
		}
		if !matched {
			return false, false
		}
	}
	if m.matchFlags&linux.XT_CONNTRACK_DIRECTION != 0 {
		if !pkt.IsConnTrackConfigured() {
			return false, false
		}
		original := !pkt.IsReplyPacket()
		if original == (m.invertFlags&linux.XT_CONNTRACK_DIRECTION != 0) {
			return false, false
		}
	}
	return true, false
}

// isICMPErrorPacket returns whether the packet is an ICMP or ICMPv6 error of a
// type that conntrack associates with the connection of the embedded packet.
func isICMPErrorPacket(pkt *stack.PacketBuffer) bool {
	switch pkt.TransportProtocolNumber {
	case header.ICMPv4ProtocolNumber:
		h := header.ICMPv4(pkt.TransportHeader().Slice())
		if len(h) >= header.ICMPv4MinimumSize {
			switch h.Type() {
			case header.ICMPv4DstUnreachable, header.ICMPv4TimeExceeded, header.ICMPv4ParamProblem:
				return true
			}
		}
	case header.ICMPv6ProtocolNumber:
		h := header.ICMPv6(pkt.TransportHeader().Slice())
		if len(h) >= header.ICMPv6MinimumSize {
			switch h.Type() {
			case header.ICMPv6DstUnreachable, header.ICMPv6PacketTooBig, header.ICMPv6TimeExceeded, header.ICMPv6ParamProblem:
				return true
			}
		}
	}
	return false
}

// packetCtStateBits maps a packet's conntrack state to the
// XT_CONNTRACK_STATE_* bitmask that --ctstate compares against, as Linux
// conntrack_mt does.
func packetCtStateBits(pkt *stack.PacketBuffer) uint16 {
	if !pkt.IsConnTrackConfigured() {
		return linux.XT_CONNTRACK_STATE_INVALID
	}
	var bits uint16
	if isICMPErrorPacket(pkt) {
		// Conntrack only tracks an ICMP error when the embedded packet belongs
		// to an existing connection. Linux marks such errors RELATED
		// (nf_conntrack_inet_error).
		bits = linux.XT_CONNTRACK_STATE_RELATED
	} else {
		switch pkt.ConnectionTrackingState() {
		case stack.ConnTrackStateNew:
			bits = linux.XT_CONNTRACK_STATE_NEW
		case stack.ConnTrackStateEstablished, stack.ConnTrackStateEstablishedReply:
			bits = linux.XT_CONNTRACK_STATE_ESTABLISHED
		case stack.ConnTrackStateRelated:
			bits = linux.XT_CONNTRACK_STATE_RELATED
		default:
			// Linux detaches the connection from an invalid packet, so no NAT
			// bits apply.
			return linux.XT_CONNTRACK_STATE_INVALID
		}
	}
	// The NAT bits describe the connection, so they apply to RELATED packets
	// too. Linux sets them only when NAT changed the tuple.
	if pkt.IsNATApplied(stack.DNAT) {
		bits |= linux.XT_CONNTRACK_STATE_DNAT
	}
	if pkt.IsNATApplied(stack.SNAT) {
		bits |= linux.XT_CONNTRACK_STATE_SNAT
	}
	return bits
}
