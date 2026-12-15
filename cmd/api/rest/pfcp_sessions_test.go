// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC

package rest

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/edgecomllc/eupf/cmd/core"
	"github.com/gin-gonic/gin"
)

// testHandler has two associations with 350 sessions in all, more than one batch.
func testHandler() *ApiHandler {
	conn := &core.PfcpConnection{NodeAssociations: map[string]*core.NodeAssociation{}}
	for addr, seids := range map[string][2]uint64{"10.0.0.1": {1001, 1150}, "10.0.0.2": {1, 200}} {
		association := core.NewNodeAssociation("cp-"+addr, addr)
		for seid := seids[0]; seid <= seids[1]; seid++ {
			session := core.NewSession(seid, seid+5000, "", "", false)
			session.PutPDR(1, core.SPDRInfo{PdrID: 1, Teid: uint32(seid)})
			session.PutPDR(2, core.SPDRInfo{PdrID: 2, Ipv4: net.IPv4(10, 60, byte(seid>>8), byte(seid))})
			association.Sessions[seid] = session
		}
		conn.NodeAssociations[addr] = association
	}
	return &ApiHandler{pfcpSrv: map[string]*core.PfcpConnection{core.N4PFCPKeyName: conn}}
}

func get(h *ApiHandler, path string) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	h.initDefaultRoutes(router.Group(""))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

func TestListPfcpSessions(t *testing.T) {
	h := testHandler()
	for _, c := range []struct {
		query string
		count int
		first uint64
	}{
		{"", 350, 1001},
		{"?teid=150", 1, 150},
		{"?ip=10.60.4.10", 1, 1034},
		{"?ip=10.60.0.9&teid=7", 2, 9},
		{"?teid=99999", 0, 0},
	} {
		w := get(h, "/pfcp_sessions"+c.query)
		var sessions []core.Session
		if err := json.Unmarshal(w.Body.Bytes(), &sessions); err != nil || w.Code != http.StatusOK {
			t.Errorf("%q: status %d, %v", c.query, w.Code, err)
			continue
		}
		if sessions == nil || len(sessions) != c.count || (c.count > 0 && sessions[0].LocalSEID != c.first) {
			t.Errorf("%q: %d sessions, want %d starting with %d", c.query, len(sessions), c.count, c.first)
		}
	}
	for _, query := range []string{"?ip=x", "?teid=-1", "?teid=4294967296"} {
		w := get(h, "/pfcp_sessions"+query)
		var text string
		if err := json.Unmarshal(w.Body.Bytes(), &text); err != nil || w.Code != http.StatusBadRequest {
			t.Errorf("%q: status %d, body %s", query, w.Code, w.Body)
		}
	}
}

func TestListPfcpAssociationsFull(t *testing.T) {
	w := get(testHandler(), "/pfcp_associations/full")
	var associations map[string]struct {
		ID       string
		Sessions map[uint64]core.Session
	}
	if err := json.Unmarshal(w.Body.Bytes(), &associations); err != nil {
		t.Fatalf("status %d, %v", w.Code, err)
	}
	if len(associations) != 2 || associations["10.0.0.1"].ID != "cp-10.0.0.1" ||
		len(associations["10.0.0.1"].Sessions) != 150 || len(associations["10.0.0.2"].Sessions) != 200 ||
		associations["10.0.0.2"].Sessions[77].RemoteSEID != 5077 {
		t.Errorf("%d associations, %d and %d sessions", len(associations), len(associations["10.0.0.1"].Sessions), len(associations["10.0.0.2"].Sessions))
	}
}
