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
	"bytes"
	"fmt"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/marshal"
	"gvisor.dev/gvisor/pkg/syserr"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/faketime"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

var (
	addrTypeLocalV4  = netip.AddrFrom4([4]byte{192, 0, 2, 1})
	addrTypeRemoteV4 = netip.AddrFrom4([4]byte{198, 51, 100, 1})
	addrTypeLocalV6  = netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})
	addrTypeRemoteV6 = netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 2})
)

func ipv4Packet(src, dst netip.Addr) *stack.PacketBuffer {
	b := make([]byte, header.IPv4MinimumSize)
	header.IPv4(b).Encode(&header.IPv4Fields{
		TotalLength: uint16(header.IPv4MinimumSize),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     src,
		DstAddr:     dst,
	})
	return networkPacket(b, header.IPv4ProtocolNumber)
}

func ipv6Packet(src, dst netip.Addr) *stack.PacketBuffer {
	b := make([]byte, header.IPv6MinimumSize)
	header.IPv6(b).Encode(&header.IPv6Fields{
		TransportProtocol: header.UDPProtocolNumber,
		HopLimit:          64,
		SrcAddr:           src,
		DstAddr:           dst,
	})
	return networkPacket(b, header.IPv6ProtocolNumber)
}

func networkPacket(b []byte, netProto tcpip.NetworkProtocolNumber) *stack.PacketBuffer {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(b),
	})
	if _, ok := pkt.NetworkHeader().Consume(len(b)); !ok {
		panic("NetworkHeader.Consume failed")
	}
	pkt.NetworkProtocolNumber = netProto
	return pkt
}

// addrTypeStack returns a stack with 127.0.0.1/8 (as on runsc's lo),
// addrTypeLocalV4 and addrTypeLocalV6 assigned.
func addrTypeStack(t *testing.T) *stack.Stack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		Clock:            &faketime.NullClock{},
	})
	t.Cleanup(s.Destroy)
	if err := s.CreateNIC(1, loopback.New()); err != nil {
		t.Fatalf("CreateNIC: %s", err)
	}
	for _, pa := range []tcpip.ProtocolAddress{
		{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.MustParsePrefix("127.0.0.1/8")},
		{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.FullPrefix(addrTypeLocalV4)},
		{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: tcpip.FullPrefix(addrTypeLocalV6)},
	} {
		if err := s.AddProtocolAddress(1, pa, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress(%s): %s", pa.AddressWithPrefix, err)
		}
	}
	return s
}

// newAddrTypeMatcher parses info as iptables would send it.
func newAddrTypeMatcher(t *testing.T, netProto tcpip.NetworkProtocolNumber, info linux.XTAddrtypeInfoV1, s *stack.Stack) *AddrtypeMatcher {
	t.Helper()
	filter := emptyIPv4Filter
	if netProto == header.IPv6ProtocolNumber {
		filter = emptyIPv6Filter
	}
	m, err := (addrtypeMarshaler{rev: 1}).unmarshal(nil, s, marshal.Marshal(&info), filter)
	if err != nil {
		t.Fatalf("unmarshal(%+v): %v", info, err)
	}
	return m.(*AddrtypeMatcher)
}

func TestAddrTypeIPv4(t *testing.T) {
	s := addrTypeStack(t)
	for _, test := range []struct {
		name string
		dst  netip.Addr
		mask uint16
		want bool
	}{
		{name: "assigned is LOCAL", dst: addrTypeLocalV4, mask: linux.XT_ADDRTYPE_LOCAL, want: true},
		{name: "assigned is not UNICAST", dst: addrTypeLocalV4, mask: linux.XT_ADDRTYPE_UNICAST, want: false},
		{name: "remote is UNICAST", dst: addrTypeRemoteV4, mask: linux.XT_ADDRTYPE_UNICAST, want: true},
		{name: "remote is not LOCAL", dst: addrTypeRemoteV4, mask: linux.XT_ADDRTYPE_LOCAL, want: false},
		{name: "loopback is LOCAL", dst: netip.AddrFrom4([4]byte{127, 1, 2, 3}), mask: linux.XT_ADDRTYPE_LOCAL, want: true},
		{name: "loopback subnet broadcast is BROADCAST", dst: netip.AddrFrom4([4]byte{127, 255, 255, 255}), mask: linux.XT_ADDRTYPE_BROADCAST, want: true},
		{name: "loopback subnet broadcast is not LOCAL", dst: netip.AddrFrom4([4]byte{127, 255, 255, 255}), mask: linux.XT_ADDRTYPE_LOCAL, want: false},
		{name: "127.0.0.5 is LOCAL", dst: netip.AddrFrom4([4]byte{127, 0, 0, 5}), mask: linux.XT_ADDRTYPE_LOCAL, want: true},
		{name: "127.0.0.5 is not BROADCAST", dst: netip.AddrFrom4([4]byte{127, 0, 0, 5}), mask: linux.XT_ADDRTYPE_BROADCAST, want: false},
		{name: "multicast is MULTICAST", dst: netip.AddrFrom4([4]byte{224, 0, 0, 1}), mask: linux.XT_ADDRTYPE_MULTICAST, want: true},
		{name: "multicast is not LOCAL", dst: netip.AddrFrom4([4]byte{224, 0, 0, 1}), mask: linux.XT_ADDRTYPE_LOCAL, want: false},
		{name: "limited broadcast is BROADCAST", dst: header.IPv4Broadcast, mask: linux.XT_ADDRTYPE_BROADCAST, want: true},
		{name: "0.0.0.0 is BROADCAST", dst: header.IPv4Any, mask: linux.XT_ADDRTYPE_BROADCAST, want: true},
		{name: "0.1.2.3 is BROADCAST", dst: netip.AddrFrom4([4]byte{0, 1, 2, 3}), mask: linux.XT_ADDRTYPE_BROADCAST, want: true},
		{name: "0.0.0.0 is not UNICAST", dst: header.IPv4Any, mask: linux.XT_ADDRTYPE_UNICAST, want: false},
		{name: "any of LOCAL or UNICAST", dst: addrTypeRemoteV4, mask: linux.XT_ADDRTYPE_LOCAL | linux.XT_ADDRTYPE_UNICAST, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := newAddrTypeMatcher(t, header.IPv4ProtocolNumber, linux.XTAddrtypeInfoV1{Dest: test.mask}, s)
			pkt := ipv4Packet(addrTypeRemoteV4, test.dst)
			defer pkt.DecRef()
			if got, hotdrop := m.Match(stack.Input, pkt, "", ""); got != test.want || hotdrop {
				t.Errorf("Match() = (%t, %t), want (%t, false)", got, hotdrop, test.want)
			}
		})
	}
}

func TestAddrTypeIPv6(t *testing.T) {
	s := addrTypeStack(t)
	mcast := netip.AddrFrom16([16]byte{0xff, 0x02, 15: 1})
	mapped := netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 192, 13: 0, 14: 2, 15: 1})
	for _, test := range []struct {
		name string
		dst  netip.Addr
		mask uint16
		want bool
	}{
		{name: "assigned is LOCAL", dst: addrTypeLocalV6, mask: linux.XT_ADDRTYPE_LOCAL, want: true},
		{name: "assigned is also UNICAST", dst: addrTypeLocalV6, mask: linux.XT_ADDRTYPE_UNICAST, want: true},
		{name: "assigned is UNICAST and LOCAL", dst: addrTypeLocalV6, mask: linux.XT_ADDRTYPE_UNICAST | linux.XT_ADDRTYPE_LOCAL, want: true},
		{name: "loopback is LOCAL", dst: header.IPv6Loopback, mask: linux.XT_ADDRTYPE_LOCAL, want: true},
		{name: "loopback is UNICAST", dst: header.IPv6Loopback, mask: linux.XT_ADDRTYPE_UNICAST, want: true},
		{name: "remote is UNICAST", dst: addrTypeRemoteV6, mask: linux.XT_ADDRTYPE_UNICAST, want: true},
		{name: "remote is not LOCAL", dst: addrTypeRemoteV6, mask: linux.XT_ADDRTYPE_LOCAL, want: false},
		{name: "remote is not UNICAST and LOCAL", dst: addrTypeRemoteV6, mask: linux.XT_ADDRTYPE_UNICAST | linux.XT_ADDRTYPE_LOCAL, want: false},
		{name: "multicast is MULTICAST", dst: mcast, mask: linux.XT_ADDRTYPE_MULTICAST, want: true},
		{name: "multicast is not UNICAST", dst: mcast, mask: linux.XT_ADDRTYPE_UNICAST, want: false},
		{name: "nothing is UNICAST and MULTICAST", dst: mcast, mask: linux.XT_ADDRTYPE_UNICAST | linux.XT_ADDRTYPE_MULTICAST, want: false},
		{name: "unspecified is UNSPEC", dst: header.IPv6Any, mask: linux.XT_ADDRTYPE_UNSPEC, want: true},
		{name: "unspecified is not UNICAST", dst: header.IPv6Any, mask: linux.XT_ADDRTYPE_UNICAST, want: false},
		{name: "remote is not UNSPEC", dst: addrTypeRemoteV6, mask: linux.XT_ADDRTYPE_UNSPEC, want: false},
		{name: "v4-mapped is not UNICAST", dst: mapped, mask: linux.XT_ADDRTYPE_UNICAST, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := newAddrTypeMatcher(t, header.IPv6ProtocolNumber, linux.XTAddrtypeInfoV1{Dest: test.mask}, s)
			pkt := ipv6Packet(addrTypeRemoteV6, test.dst)
			defer pkt.DecRef()
			if got, hotdrop := m.Match(stack.Input, pkt, "", ""); got != test.want || hotdrop {
				t.Errorf("Match() = (%t, %t), want (%t, false)", got, hotdrop, test.want)
			}
		})
	}
}

func TestAddrTypeSourceAndInvert(t *testing.T) {
	s := addrTypeStack(t)
	pkt := ipv4Packet(addrTypeLocalV4, addrTypeRemoteV4)
	defer pkt.DecRef()
	for _, test := range []struct {
		name string
		info linux.XTAddrtypeInfoV1
		want bool
	}{
		{name: "src LOCAL", info: linux.XTAddrtypeInfoV1{Source: linux.XT_ADDRTYPE_LOCAL}, want: true},
		{name: "! src LOCAL", info: linux.XTAddrtypeInfoV1{Source: linux.XT_ADDRTYPE_LOCAL, Flags: linux.XT_ADDRTYPE_INVERT_SOURCE}, want: false},
		{name: "! dst LOCAL", info: linux.XTAddrtypeInfoV1{Dest: linux.XT_ADDRTYPE_LOCAL, Flags: linux.XT_ADDRTYPE_INVERT_DEST}, want: true},
		{name: "src LOCAL and dst LOCAL", info: linux.XTAddrtypeInfoV1{Source: linux.XT_ADDRTYPE_LOCAL, Dest: linux.XT_ADDRTYPE_LOCAL}, want: false},
		{name: "no masks", info: linux.XTAddrtypeInfoV1{}, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := newAddrTypeMatcher(t, header.IPv4ProtocolNumber, test.info, s)
			if got, _ := m.Match(stack.Input, pkt, "", ""); got != test.want {
				t.Errorf("Match() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestAddrTypeUnmarshal(t *testing.T) {
	for _, test := range []struct {
		name     string
		netProto tcpip.NetworkProtocolNumber
		info     linux.XTAddrtypeInfoV1
		size     int
		wantErr  bool
	}{
		{name: "ipv4 LOCAL", netProto: header.IPv4ProtocolNumber, info: linux.XTAddrtypeInfoV1{Dest: linux.XT_ADDRTYPE_LOCAL}},
		{name: "ipv6 LOCAL", netProto: header.IPv6ProtocolNumber, info: linux.XTAddrtypeInfoV1{Dest: linux.XT_ADDRTYPE_LOCAL}},
		{name: "ipv4 BROADCAST", netProto: header.IPv4ProtocolNumber, info: linux.XTAddrtypeInfoV1{Dest: linux.XT_ADDRTYPE_BROADCAST}},
		{name: "ipv6 BROADCAST", netProto: header.IPv6ProtocolNumber, info: linux.XTAddrtypeInfoV1{Dest: linux.XT_ADDRTYPE_BROADCAST}, wantErr: true},
		{name: "ipv4 BLACKHOLE", netProto: header.IPv4ProtocolNumber, info: linux.XTAddrtypeInfoV1{Dest: linux.XT_ADDRTYPE_BLACKHOLE}, wantErr: true},
		{name: "ipv6 BLACKHOLE", netProto: header.IPv6ProtocolNumber, info: linux.XTAddrtypeInfoV1{Dest: linux.XT_ADDRTYPE_BLACKHOLE}, wantErr: true},
		{name: "ipv6 ANYCAST", netProto: header.IPv6ProtocolNumber, info: linux.XTAddrtypeInfoV1{Source: linux.XT_ADDRTYPE_ANYCAST}, wantErr: true},
		{name: "ipv4 limit iface in", netProto: header.IPv4ProtocolNumber, info: linux.XTAddrtypeInfoV1{Dest: linux.XT_ADDRTYPE_LOCAL, Flags: linux.XT_ADDRTYPE_LIMIT_IFACE_IN}},
		{name: "ipv6 limit iface in", netProto: header.IPv6ProtocolNumber, info: linux.XTAddrtypeInfoV1{Dest: linux.XT_ADDRTYPE_LOCAL, Flags: linux.XT_ADDRTYPE_LIMIT_IFACE_IN}, wantErr: true},
		{name: "ipv4 limit iface in+out", netProto: header.IPv4ProtocolNumber, info: linux.XTAddrtypeInfoV1{Dest: linux.XT_ADDRTYPE_LOCAL, Flags: linux.XT_ADDRTYPE_LIMIT_IFACE_IN | linux.XT_ADDRTYPE_LIMIT_IFACE_OUT}, wantErr: true},
		{name: "short", netProto: header.IPv4ProtocolNumber, size: linux.SizeOfXTAddrtypeInfoV1 - 1, wantErr: true},
		{name: "long", netProto: header.IPv4ProtocolNumber, size: linux.SizeOfXTAddrtypeInfoV1 + 8, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			buf := marshal.Marshal(&test.info)
			if test.size != 0 {
				buf = make([]byte, test.size)
			}
			filter := emptyIPv4Filter
			if test.netProto == header.IPv6ProtocolNumber {
				filter = emptyIPv6Filter
			}
			m, err := (addrtypeMarshaler{rev: 1}).unmarshal(nil, nil, buf, filter)
			if gotErr := err != nil; gotErr != test.wantErr {
				t.Fatalf("unmarshal() error = %v, want error %t", err, test.wantErr)
			}
			if err == nil {
				if got := (addrtypeMarshaler{rev: 1}).marshal(m.(matcher)); len(got) != linux.SizeOfXTEntryMatch+linux.SizeOfXTAddrtypeInfoV1 {
					t.Errorf("marshal() size = %d, want %d", len(got), linux.SizeOfXTEntryMatch+linux.SizeOfXTAddrtypeInfoV1)
				}
			}
		})
	}
}

func TestAddrtypeABI(t *testing.T) {
	for _, rev := range []uint8{0, 1} {
		t.Run(fmt.Sprint(rev), func(t *testing.T) {
			var data []byte
			if rev == 0 {
				info := linux.XTAddrtypeInfo{Source: linux.XT_ADDRTYPE_UNICAST, Dest: linux.XT_ADDRTYPE_LOCAL, InvertSource: 0, InvertDest: 1}
				data = marshal.Marshal(&info)
			} else {
				info := linux.XTAddrtypeInfoV1{Source: linux.XT_ADDRTYPE_UNICAST, Dest: linux.XT_ADDRTYPE_LOCAL, Flags: linux.XT_ADDRTYPE_INVERT_DEST | linux.XT_ADDRTYPE_LIMIT_IFACE_IN}
				data = marshal.Marshal(&info)
			}
			buf := marshalEntryMatch(matcherNameAddrtype, data)
			var entry linux.XTEntryMatch
			entry.UnmarshalBytes(buf)
			entry.Revision = rev
			entry.MarshalBytes(buf)
			parsed, err := parseMatchers(nil, nil, emptyIPv4Filter, buf)
			if err != nil {
				t.Fatal(err)
			}
			got := parsed[0].(*AddrtypeMatcher)
			if got.rev != rev || got.invertSource != 0 || got.invertDest != 1 {
				t.Fatalf("wrong revision/inversion: %+v", got)
			}
			if output := marshalMatcher(got); !bytes.Equal(output, buf) {
				t.Fatalf("ABI round trip changed: %x != %x", output, buf)
			}
			entry.Revision = 2
			entry.MarshalBytes(buf)
			if _, err := parseMatchers(nil, nil, emptyIPv4Filter, buf); err == nil {
				t.Fatal("accepted unknown revision")
			}
		})
	}
}

func TestAddrtypeInvalidABI(t *testing.T) {
	for _, rev := range []uint8{0, 1} {
		m := addrtypeMarshaler{rev: rev}
		for _, length := range []int{0, 4, 7, 9, 17} {
			if _, err := m.unmarshal(nil, nil, make([]byte, length), emptyIPv4Filter); err == nil {
				t.Errorf("rev %d accepted %d bytes", rev, length)
			}
		}
	}
	if _, err := (addrtypeMarshaler{rev: 0}).unmarshal(nil, nil, make([]byte, 16), emptyIPv6Filter); err == nil {
		t.Error("rev 0 accepted IPv6")
	}
	info := linux.XTAddrtypeInfoV1{Flags: linux.XT_ADDRTYPE_LIMIT_IFACE_IN | linux.XT_ADDRTYPE_LIMIT_IFACE_OUT}
	if _, err := (addrtypeMarshaler{rev: 1}).unmarshal(nil, nil, marshal.Marshal(&info), emptyIPv4Filter); err == nil {
		t.Fatal("accepted both interface limits")
	}
}

func addrtypeStack(t *testing.T, local netip.Addr) *stack.Stack {
	t.Helper()
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
	t.Cleanup(s.Destroy)
	for id := tcpip.NICID(1); id <= 2; id++ {
		if err := s.CreateNICWithOptions(id, channel.New(1, 1500, ""), stack.NICOptions{Name: fmt.Sprintf("eth%d", id)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(local, 24)}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	// Spoofing must not make remote addresses look LOCAL to the matcher.
	if err := s.SetSpoofing(2, true); err != nil {
		t.Fatal(err)
	}
	return s
}

func addrtypePacket(src, dst netip.Addr) *stack.PacketBuffer {
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: header.IPv4MinimumSize})
	p.NetworkProtocolNumber = header.IPv4ProtocolNumber
	header.IPv4(p.NetworkHeader().Push(header.IPv4MinimumSize)).Encode(&header.IPv4Fields{TotalLength: header.IPv4MinimumSize, SrcAddr: src, DstAddr: dst, TTL: 64})
	return p
}

func TestAddrtypeNamespaceAndAddressClasses(t *testing.T) {
	local := netip.AddrFrom4([4]byte{192, 0, 2, 1})
	s := addrtypeStack(t, local)
	other := addrtypeStack(t, netip.AddrFrom4([4]byte{198, 51, 100, 1}))
	for _, test := range []struct {
		addr [4]byte
		kind uint16
	}{
		{[4]byte{192, 0, 2, 1}, linux.XT_ADDRTYPE_LOCAL},
		{[4]byte{192, 0, 2, 99}, linux.XT_ADDRTYPE_UNICAST},
		{[4]byte{198, 51, 100, 1}, linux.XT_ADDRTYPE_UNICAST},
		{[4]byte{192, 0, 2, 255}, linux.XT_ADDRTYPE_BROADCAST},
		{[4]byte{192, 0, 2, 0}, linux.XT_ADDRTYPE_UNICAST},
		{[4]byte{0, 1, 2, 3}, linux.XT_ADDRTYPE_BROADCAST},
		{[4]byte{255, 255, 255, 255}, linux.XT_ADDRTYPE_BROADCAST},
		{[4]byte{224, 0, 0, 1}, linux.XT_ADDRTYPE_MULTICAST},
	} {
		a := netip.AddrFrom4(test.addr)
		t.Run(a.String(), func(t *testing.T) {
			m := AddrtypeMatcher{stack: s, source: linux.XT_ADDRTYPE_LOCAL, dest: test.kind}
			p := addrtypePacket(local, a)
			defer p.DecRef()
			if match, hotdrop := m.Match(stack.Output, p, "", "eth1"); !match || hotdrop {
				t.Fatalf("Match = %t,%t", match, hotdrop)
			}
			m.invertDest = 1
			if match, _ := m.Match(stack.Output, p, "", "eth1"); match {
				t.Fatal("inversion did not negate match")
			}
		})
	}
	p := addrtypePacket(local, local)
	defer p.DecRef()
	for _, limit := range []uint32{linux.XT_ADDRTYPE_LIMIT_IFACE_IN, linux.XT_ADDRTYPE_LIMIT_IFACE_OUT} {
		m := AddrtypeMatcher{stack: s, dest: linux.XT_ADDRTYPE_LOCAL, flags: limit}
		if match, _ := m.Match(stack.Forward, p, "eth1", "eth1"); !match {
			t.Fatal("failed scoped LOCAL")
		}
		if match, _ := m.Match(stack.Forward, p, "eth2", "eth2"); match {
			t.Fatal("matched LOCAL on wrong interface")
		}
	}
	m := AddrtypeMatcher{stack: other, dest: linux.XT_ADDRTYPE_LOCAL}
	if match, _ := m.Match(stack.Output, p, "", "eth1"); match {
		t.Fatal("leaked another namespace's LOCAL address")
	}
	if err := s.RemoveAddress(1, local); err != nil {
		t.Fatal(err)
	}
	m.stack = s
	if match, _ := m.Match(stack.Output, p, "", "eth1"); match {
		t.Fatal("cached removed address")
	}
}

// A subnet's lowest address is ordinary unicast until explicitly assigned.
func TestAddrtypeAssignedSubnetLowestAddress(t *testing.T) {
	addr := netip.AddrFrom4([4]byte{192, 0, 2, 0})
	s := addrtypeStack(t, addr)
	p := addrtypePacket(addr, addr)
	defer p.DecRef()
	m := AddrtypeMatcher{stack: s, source: linux.XT_ADDRTYPE_LOCAL, dest: linux.XT_ADDRTYPE_LOCAL}
	if match, hotdrop := m.Match(stack.Output, p, "", "eth1"); !match || hotdrop {
		t.Fatalf("assigned lowest address: Match = %t,%t", match, hotdrop)
	}
}

func TestAddrtypeTableBindingAndHooks(t *testing.T) {
	for _, flags := range []uint32{0, linux.XT_ADDRTYPE_LIMIT_IFACE_IN, linux.XT_ADDRTYPE_LIMIT_IFACE_OUT} {
		for _, hook := range []stack.Hook{stack.Prerouting, stack.Input, stack.Output, stack.Postrouting} {
			t.Run(fmt.Sprintf("flags=%d/hook=%d", flags, hook), func(t *testing.T) {
				accept := &acceptTarget{AcceptTarget: stack.AcceptTarget{NetworkProtocol: header.IPv4ProtocolNumber}}
				table := stack.Table{BuiltinChains: makeHookEntries(map[stack.Hook]int{}), Underflows: makeHookEntries(map[stack.Hook]int{})}
				index := -1
				for _, h := range []stack.Hook{stack.Prerouting, stack.Input, stack.Output, stack.Postrouting} {
					table.BuiltinChains[h] = len(table.Rules)
					if h == hook {
						index = len(table.Rules)
						rule := makeRule(accept)
						rule.Matchers = []stack.Matcher{&AddrtypeMatcher{rev: 1, dest: linux.XT_ADDRTYPE_LOCAL, flags: flags}}
						table.Rules = append(table.Rules, rule)
					}
					table.Underflows[h] = len(table.Rules)
					table.Rules = append(table.Rules, makeRule(accept))
				}
				s := addrtypeStack(t, netip.AddrFrom4([4]byte{192, 0, 2, 1}))
				err := SetEntries(nil, s, marshalReplace(table, natTable, false), false)
				invalid := flags == linux.XT_ADDRTYPE_LIMIT_IFACE_IN && (hook == stack.Output || hook == stack.Postrouting) || flags == linux.XT_ADDRTYPE_LIMIT_IFACE_OUT && (hook == stack.Prerouting || hook == stack.Input)
				if invalid {
					if err != syserr.ErrInvalidArgument {
						t.Fatalf("invalid hook: %v", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				got := s.IPTables().GetTable(stack.NATID, false).Rules[index].Matchers[0].(*AddrtypeMatcher)
				if got.stack != s {
					t.Fatal("matcher not bound to owning network stack")
				}
			})
		}
	}
}
