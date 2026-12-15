// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC

package ebpf

import (
	"encoding/binary"
	"net"
	"testing"
	"unsafe"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// A G-PDU relayed from one GTP-U tunnel to another counts as uplink or
// downlink usage by the Source Interface of the PDR it matched.
func TestUrrDirectionOfRelayedGtp(t *testing.T) {
	if err := IncreaseResourceLimits(); err != nil {
		t.Fatalf("can't increase resource limits: %s", err)
	}
	bpfObjects := NewBpfObjects()
	if err := bpfObjects.Load(); err != nil {
		t.Fatalf("loading bpf objects failed: %s", err)
	}
	defer func() { _ = bpfObjects.Close() }()
	if err := bpfObjects.GlobalConfig.Set(IpEntrypointDataplaneConfig{
		N3Ipv4Address: binary.LittleEndian.Uint32(n3IP.To4()),
		N9Ipv4Address: binary.LittleEndian.Uint32(n3IP.To4()),
	}); err != nil {
		t.Fatalf("can't set dataplane global config: %s", err)
	}

	farID, err := bpfObjects.NewFar(FarInfo{Action: 2, OuterHeaderCreation: 1, Teid: 99, RemoteIP: binary.LittleEndian.Uint32(n9IP.To4())})
	if err != nil {
		t.Fatal(err)
	}
	qerID, err := bpfObjects.NewQer(QerInfo{})
	if err != nil {
		t.Fatal(err)
	}

	filter := SdfFilter{Protocol: 1} // any IP packet
	for i, c := range []struct {
		name     string
		downlink bool
		sdf      []SdfFilter
	}{
		{"access side", false, nil},
		{"core side", true, nil},
		{"core side, SDF filter", true, []SdfFilter{filter}},
	} {
		t.Run(c.name, func(t *testing.T) {
			teid := uint32(1000 + i)
			urrID, err := bpfObjects.NewUrr(UrrInfo{})
			if err != nil {
				t.Fatal(err)
			}
			if err := bpfObjects.PutPdrUplink(teid, PdrInfo{FarId: farID, QerId: qerID, Urr1Id: urrID, Downlink: c.downlink, SdfFilter: c.sdf}); err != nil {
				t.Fatal(err)
			}
			if _, _, err := bpfObjects.UpfIpEntrypointFunc.Test(relayedGpdu(t, teid)); err != nil {
				t.Fatalf("test run failed: %s", err)
			}
			usage := IpEntrypointUrrInfo{}
			if err := bpfObjects.UrrMap.Lookup(urrID, unsafe.Pointer(&usage)); err != nil {
				t.Fatal(err)
			}
			got, other := usage.Ul, usage.Dl
			if c.downlink {
				got, other = usage.Dl, usage.Ul
			}
			if got == 0 || other != 0 {
				t.Fatalf("uplink %d bytes, downlink %d bytes", usage.Ul, usage.Dl)
			}
		})
	}
}

func relayedGpdu(t *testing.T, teid uint32) []byte {
	t.Helper()
	packet := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(packet, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{SrcMAC: n9MAC, DstMAC: n3MAC, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: n9IP, DstIP: n3IP},
		&layers.UDP{SrcPort: 2152, DstPort: 2152},
		&layers.GTPv1U{Version: 1, ProtocolType: 1, MessageType: 255, TEID: teid},
		&layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolICMPv4, SrcIP: net.IP{10, 60, 0, 1}, DstIP: net.IP{1, 1, 1, 1}},
		&layers.ICMPv4{TypeCode: layers.ICMPv4TypeEchoRequest},
		gopacket.Payload(make([]byte, 100)),
	); err != nil {
		t.Fatalf("serializing input packet failed: %s", err)
	}
	return packet.Bytes()
}
