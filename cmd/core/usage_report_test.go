// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC

package core

import (
	"net"
	"testing"

	"github.com/edgecomllc/eupf/cmd/config"
	"github.com/edgecomllc/eupf/cmd/ebpf"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// urrCounters is a datapath whose URR counters only change when the test
// counts traffic, or when the control plane overwrites them.
type urrCounters struct {
	MapOperationsMock
	counters ebpf.UrrInfo
}

func (m *urrCounters) GetUrr(uint32) (ebpf.UrrInfo, error)    { return m.counters, nil }
func (m *urrCounters) DeleteUrr(uint32) (ebpf.UrrInfo, error) { return m.counters, nil }
func (m *urrCounters) UpdateUrr(_ uint32, u ebpf.UrrInfo) error {
	m.counters = u
	return nil
}

func (m *urrCounters) count(uplink, downlink uint64) {
	m.counters.UplinkVolume += uplink
	m.counters.DownlinkVolume += downlink
}

const testURRID = 0xf

func sessionWithURR(t *testing.T, datapath *urrCounters, threshold uint64) (*PfcpConnection, string, *Session) {
	t.Helper()
	conn, smfIP := PreparePfcpConnectionWithMock(t, datapath, config.UpfConfig{})
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpConn.Close() })
	conn.udpConn = udpConn

	urr := []*ie.IE{ie.NewURRID(testURRID), ie.NewMeasurementMethod(0, 1, 0)}
	if threshold > 0 {
		urr = append(urr, ie.NewVolumeThreshold(1, threshold, 0, 0))
	}
	if _, _, err := HandlePfcpSessionEstablishmentRequest(conn, message.NewSessionEstablishmentRequest(0, 0, 2, 1, 0,
		ie.NewNodeID("", "", "test"),
		ie.NewFSEID(1, net.ParseIP(smfIP), nil),
		ie.NewCreateURR(urr...),
	), smfIP); err != nil {
		t.Fatal(err)
	}
	session := conn.NodeAssociations[smfIP].Sessions[2]
	if session == nil {
		t.Fatal("no session")
	}
	return conn, smfIP, session
}

// deletionUsage deletes the session and returns the usage in its final report.
func deletionUsage(t *testing.T, conn *PfcpConnection, smfIP string) (uplink, downlink uint64) {
	t.Helper()
	resp, _, err := HandlePfcpSessionDeletionRequest(conn, message.NewSessionDeletionRequest(0, 0, 2, 1, 0), smfIP)
	if err != nil {
		t.Fatal(err)
	}
	reports := resp.(*message.SessionDeletionResponse).UsageReport
	if len(reports) != 1 {
		t.Fatalf("%d usage reports, want 1", len(reports))
	}
	v, err := reports[0].VolumeMeasurement()
	if err != nil {
		t.Fatal(err)
	}
	return v.UplinkVolume, v.DownlinkVolume
}

// The periodic check must not drop usage it doesn't report.
func TestUsageKeptUntilReported(t *testing.T) {
	datapath := &urrCounters{}
	conn, smfIP, _ := sessionWithURR(t, datapath, 0)
	for i := 0; i < 3; i++ {
		datapath.count(100, 1000)
		conn.SendReports()
	}
	if ul, dl := deletionUsage(t, conn, smfIP); ul != 300 || dl != 3000 {
		t.Errorf("deletion report: uplink %d, downlink %d; want 300 and 3000", ul, dl)
	}
}

// The volume threshold applies to the usage since the last report, not to
// what was counted between two checks.
func TestVolumeThresholdIsCumulative(t *testing.T) {
	datapath := &urrCounters{}
	conn, smfIP, session := sessionWithURR(t, datapath, 1000)
	for i, want := range []uint32{0, 0, 1, 1} { // 400, 800, 1200 (reported), 400
		datapath.count(400, 0)
		conn.SendReports()
		if got := session.GetUrr(testURRID).ReportSeqNumber; got != want {
			t.Fatalf("check %d: %d reports sent, want %d", i+1, got, want)
		}
	}
	if ul, _ := deletionUsage(t, conn, smfIP); ul != 400 {
		t.Errorf("deletion report: uplink %d, want the 400 not reported yet", ul)
	}
}

// Update URR changes the threshold and leaves the datapath counters alone.
func TestUpdateURRKeepsCounters(t *testing.T) {
	datapath := &urrCounters{}
	conn, smfIP, session := sessionWithURR(t, datapath, 1000)
	datapath.count(700, 0)
	if _, _, err := HandlePfcpSessionModificationRequest(conn, message.NewSessionModificationRequest(0, 0, 2, 1, 0,
		ie.NewUpdateURR(ie.NewURRID(testURRID), ie.NewMeasurementMethod(0, 1, 0), ie.NewVolumeThreshold(1, 5000, 0, 0)),
	), smfIP); err != nil {
		t.Fatal(err)
	}
	if got := session.GetUrr(testURRID).UrrInfo.VolumeThreshold; got != 5000 {
		t.Errorf("threshold %d, want 5000", got)
	}
	if ul, _ := deletionUsage(t, conn, smfIP); ul != 700 {
		t.Errorf("deletion report: uplink %d, want 700", ul)
	}
}
