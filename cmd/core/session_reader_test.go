// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC

package core

import (
	"encoding/json"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/edgecomllc/eupf/cmd/config"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

func TestSessionRefsAndReadSessions(t *testing.T) {
	conn := &PfcpConnection{NodeAssociations: map[string]*NodeAssociation{}}
	for addr, seids := range map[string][]uint64{"10.0.0.2": {1, 2, 3}, "10.0.0.1": {7}} {
		association := NewNodeAssociation("cp-"+addr, addr)
		for _, seid := range seids {
			association.Sessions[seid] = NewSession(seid, seid+100, "", "", false)
		}
		conn.NodeAssociations[addr] = association
	}

	refs := conn.SessionRefs()
	want := []SessionRef{{"10.0.0.1", 7}, {"10.0.0.2", 1}, {"10.0.0.2", 2}, {"10.0.0.2", 3}}
	if !slices.Equal(refs, want) {
		t.Fatalf("refs %v, want %v", refs, want)
	}

	// a session deleted after the list was taken is skipped
	delete(conn.NodeAssociations["10.0.0.2"].Sessions, 2)
	var read []uint64
	conn.ReadSessions(refs, func(_ SessionRef, s *Session) bool {
		read = append(read, s.LocalSEID)
		return true
	})
	if !slices.Equal(read, []uint64{7, 1, 3}) {
		t.Errorf("read %v", read)
	}

	if infos := conn.Associations(); len(infos) != 2 || infos[0].Addr != "10.0.0.1" || infos[1].ID != "cp-10.0.0.2" {
		t.Errorf("associations %+v", infos)
	}
}

// Sessions are listed while Run establishes and deletes them. Without
// stateMutex the race detector reports this, and the Go runtime can abort the
// process ("concurrent map iteration and map write").
func TestListSessionsDuringPfcpTraffic(t *testing.T) {
	saved := config.Conf.AssociationSetupTimeout
	config.Conf.AssociationSetupTimeout = 60
	defer func() { config.Conf.AssociationSetupTimeout = saved }()

	conn, err := NewPfcpConnection("127.0.0.1:0", "test-node", "127.0.0.1", "127.0.0.1", &MapOperationsMock{}, nil, nil, nil, DefaultProfile{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.NodeAssociations["127.0.0.1"] = NewNodeAssociation("cp", "127.0.0.1")
	go conn.Run()

	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() { // REST API and metrics
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			conn.ReadSessions(conn.SessionRefs(), func(_ SessionRef, s *Session) bool {
				_, err := json.Marshal(s)
				return err == nil
			})
			_ = conn.GetSessionCount()
			_ = conn.GetAssiciationCount()
			_ = conn.Associations()
		}
	}()

	peer, err := net.Dial("udp", conn.GetLocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	send := func(msg message.Message) message.Message {
		b := make([]byte, msg.MarshalLen())
		if err := msg.MarshalTo(b); err != nil {
			t.Fatal(err)
		}
		if _, err := peer.Write(b); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1500)
		_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := peer.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := message.Parse(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		return answer
	}

	for i := uint32(1); i <= 1000; i++ {
		answer := send(message.NewSessionEstablishmentRequest(0, 0, 0, i, 0,
			ie.NewNodeID("", "", "cp"),
			ie.NewFSEID(uint64(i), net.IPv4(127, 0, 0, 1), nil),
			ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(2)),
			ie.NewCreatePDR(ie.NewPDRID(1), ie.NewFARID(1),
				ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceCore), ie.NewUEIPAddress(2, "10.60.0.1", "", 0, 0))),
		)).(*message.SessionEstablishmentResponse)
		if i%2 == 0 {
			fseid, err := answer.UPFSEID.FSEID()
			if err != nil {
				t.Fatal(err)
			}
			send(message.NewSessionDeletionRequest(0, 0, fseid.SEID, i, 0))
		}
	}
	close(stop)
	<-stopped
	if n := conn.GetSessionCount(); n != 500 {
		t.Errorf("%d sessions, want 500", n)
	}
}
