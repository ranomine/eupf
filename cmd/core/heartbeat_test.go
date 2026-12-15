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

// Responses that nobody waits for don't block the caller, and the newest is kept.
func TestHandleHeartbeatDoesNotBlock(t *testing.T) {
	association := NewNodeAssociation("cp", "192.0.2.1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for seq := uint32(1); seq <= 3; seq++ {
			association.HandleHeartbeat(seq)
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("HandleHeartbeat blocks")
	}
	if seq := <-association.HeartbeatChannel; seq != 3 {
		t.Errorf("response %d kept, want 3", seq)
	}
}

// heartbeatPeer is a CP function with an association to a running connection.
// respond returns whether to answer the n-th heartbeat, and after what delay.
func heartbeatPeer(t *testing.T, retries uint32, respond func(n int) (bool, time.Duration)) *PfcpConnection {
	t.Helper()
	saved := config.Conf
	t.Cleanup(func() { config.Conf = saved })
	config.Conf.AssociationSetupTimeout = 60
	config.Conf.HeartbeatInterval = 1
	config.Conf.HeartbeatTimeout = 1
	config.Conf.HeartbeatRetries = retries

	conn, err := NewPfcpConnection("127.0.0.1:0", "test-node", "127.0.0.1", "127.0.0.1", &MapOperationsMock{}, nil, nil, nil, DefaultProfile{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Close)
	association := NewNodeAssociation("cp", "127.0.0.1")
	conn.NodeAssociations["127.0.0.1"] = association
	go conn.Run()

	upf, err := net.ResolveUDPAddr("udp", conn.GetLocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	// heartbeats go to the PFCP port of the peer
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8805})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	send := func(msg message.Message) {
		b := make([]byte, msg.MarshalLen())
		if err := msg.MarshalTo(b); err == nil {
			_, _ = peer.WriteToUDP(b, upf)
		}
	}
	ended := make(chan struct{})
	go func() {
		association.ScheduleHeartbeat(conn)
		close(ended)
	}()
	t.Cleanup(func() { // it reads the configuration, which is restored next
		association.Close()
		select {
		case <-ended:
		case <-time.After(2 * time.Second):
			t.Error("ScheduleHeartbeat didn't return")
		}
	})
	go func() {
		buf := make([]byte, 1500)
		for n := 1; ; {
			size, _, err := peer.ReadFromUDP(buf)
			if err != nil {
				return
			}
			msg, err := message.Parse(buf[:size])
			if err != nil || msg.MessageType() != message.MsgTypeHeartbeatRequest {
				continue
			}
			if ok, delay := respond(n); ok {
				time.AfterFunc(delay, func() {
					send(message.NewHeartbeatResponse(msg.Sequence(), ie.NewRecoveryTimeStamp(time.Now())))
				})
			}
			n++
		}
	}()
	return conn
}

// requireAnswer checks that the connection still handles PFCP messages.
// The request is for an unknown session: it is rejected with or without an association.
func requireAnswer(t *testing.T, conn *PfcpConnection) {
	t.Helper()
	client, err := net.Dial("udp", conn.GetLocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	req := message.NewSessionDeletionRequest(0, 0, 99, 1, 0)
	b := make([]byte, req.MarshalLen())
	if err := req.MarshalTo(b); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(b); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Read(make([]byte, 1500)); err != nil {
		t.Errorf("PFCP isn't handled any more: %s", err)
	}
}

// The response to the last allowed heartbeat arrives just after its timeout,
// while the failure is being reported.
func TestLateHeartbeatResponseAtRetryLimit(t *testing.T) {
	conn := heartbeatPeer(t, 3, func(n int) (bool, time.Duration) {
		return n == 3, 1050 * time.Millisecond
	})
	time.Sleep(6 * time.Second) // three heartbeats of 1 s each, and the report
	requireAnswer(t, conn)
	if !t.Failed() && conn.GetAssiciationCount() != 0 {
		t.Error("the association wasn't deleted")
	}
}

// A peer that answers in time keeps its association.
func TestAnsweredHeartbeatsKeepAssociation(t *testing.T) {
	conn := heartbeatPeer(t, 1, func(int) (bool, time.Duration) { return true, 10 * time.Millisecond })
	time.Sleep(4 * time.Second)
	requireAnswer(t, conn)
	if !t.Failed() && conn.GetAssiciationCount() != 1 {
		t.Error("the association was deleted")
	}
}
