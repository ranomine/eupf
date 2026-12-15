// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC

package core

import (
	"net"
	"testing"
	"time"

	"github.com/edgecomllc/eupf/cmd/config"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// startConnection runs a PFCP connection on a free loopback port; done is
// closed when Run returns.
func startConnection(t *testing.T) (conn *PfcpConnection, done chan struct{}) {
	t.Helper()
	saved := config.Conf.AssociationSetupTimeout
	config.Conf.AssociationSetupTimeout = 60
	conn, err := NewPfcpConnection("127.0.0.1:0", "test-node", "127.0.0.1", "127.0.0.1", &MapOperationsMock{}, nil, nil, nil, DefaultProfile{})
	if err != nil {
		t.Fatal(err)
	}
	done = make(chan struct{})
	go func() {
		conn.Run()
		close(done)
	}()
	t.Cleanup(func() {
		conn.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("Run didn't return after Close")
		}
		config.Conf.AssociationSetupTimeout = saved
	})
	return conn, done
}

// exchange sends msg to the PFCP address and returns the answer.
func exchange(t *testing.T, to string, msg message.Message) message.Message {
	t.Helper()
	peer, err := net.Dial("udp", to)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	b := make([]byte, msg.MarshalLen())
	if err := msg.MarshalTo(b); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write(b); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65535)
	_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := peer.Read(buf)
	if err != nil {
		t.Fatalf("no answer to a %d-byte %s: %s", len(b), msg.MessageTypeName(), err)
	}
	answer, err := message.Parse(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	return answer
}

// establishment is a Session Establishment Request with the given number of PDRs.
func establishment(pdrs int) message.Message {
	ies := []*ie.IE{
		ie.NewNodeID("", "", "cp"),
		ie.NewFSEID(1, net.IPv4(127, 0, 0, 1), nil),
	}
	for i := 1; i <= pdrs; i++ {
		ies = append(ies, ie.NewCreatePDR(
			ie.NewPDRID(uint16(i)),
			ie.NewPrecedence(255),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceCore), ie.NewUEIPAddress(2, "10.60.0.1", "", 0, 0)),
		))
	}
	return message.NewSessionEstablishmentRequest(0, 0, 0, 1, 0, ies...)
}

// A request larger than one Ethernet frame is read whole. There is no
// association, so a request that could be decoded is rejected with a response.
func TestReceiveLargeMessage(t *testing.T) {
	conn, _ := startConnection(t)
	req := establishment(60)
	if req.MarshalLen() <= 1500 {
		t.Fatalf("request is only %d bytes", req.MarshalLen())
	}
	if _, ok := exchange(t, conn.GetLocalAddr(), req).(*message.SessionEstablishmentResponse); !ok {
		t.Error("unexpected answer")
	}
}

// An event is handled at once although no PFCP message comes in.
func TestEventHandledWithoutTraffic(t *testing.T) {
	conn, _ := startConnection(t)
	time.Sleep(100 * time.Millisecond) // Run is waiting
	start := time.Now()
	conn.heartbeatFailedC <- "192.0.2.1"
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Errorf("heartbeat failure taken after %v", d)
	}
}

// After Update moves the connection to another address, it is served there.
func TestReceiveAfterUpdate(t *testing.T) {
	conn, done := startConnection(t)
	exchange(t, conn.GetLocalAddr(), establishment(1))
	old := conn.GetLocalAddr()
	if err := conn.Update("127.0.0.2:0", "test-node"); err != nil {
		t.Fatal(err)
	}
	if conn.GetLocalAddr() == old {
		t.Fatal("the address didn't change")
	}
	exchange(t, conn.GetLocalAddr(), establishment(1))
	select {
	case <-done:
		t.Error("Run returned after Update")
	default:
	}
}
