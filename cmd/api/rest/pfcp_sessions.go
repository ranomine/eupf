// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC

package rest

import (
	"bytes"
	"encoding/json"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"

	"github.com/edgecomllc/eupf/cmd/core"
	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"
)

// DeletePfcpSessions godoc
//
//	@Summary	Delete PFCP session by IMSI, MSISDN or ID
//	@Description	Deletes a PFCP session based on provided parameters. At least one parameter must be provided.
//	@Tags		PFCP
//	@Accept		json
//	@Produce	json
//	@Param		imsi	query		string	false	"IMSI of the session to delete"
//	@Param		msisdn	query		string	false	"MSISDN of the session to delete"
//	@Param		id		query		string	false	"ID of the session to delete"
//	@Success	200		{string}	string	"Session successfully deleted"
//	@Failure	400		{string}	string	"Bad Request - No parameters provided"
//	@Failure	404		{string}	string	"Session not found"
//	@Router		/pfcp_sessions [delete]
func (h *ApiHandler) deletePfcpSessions(c *gin.Context) {
	query := c.Request.URL.Query()
	if len(query) != 1 {
		log.Warn().Msgf("Can't delete session by several query parameters: %v", query)
		c.JSON(http.StatusBadRequest, gin.H{"error": "ambiguous query parameter"})
		return
	}

	if id, err := strconv.ParseUint(c.Query("id"), 10, 32); err == nil {
		for _, con := range h.GetPFCPSrv() {
			if con.ReleaseSessionByID(id) {
				c.IndentedJSON(http.StatusOK, gin.H{"message": "OK"})
				return
			}
		}

		log.Warn().Err(err).Msgf("can't release session by id: %s", c.Query("id"))
		c.JSON(http.StatusNotFound, gin.H{"error": "can't release session by id"})
		return
	}

	imsi := c.Query("imsi")
	msisdn := c.Query("msisdn")
	if imsi != "" || msisdn != "" {
		for _, con := range h.GetPFCPSrv() {
			if con.ReleaseSessionByUserID(imsi, msisdn) {
				c.IndentedJSON(http.StatusOK, gin.H{"message": "OK"})
				return
			}
		}
	}

	log.Warn().Msgf("can't release session")
	c.JSON(http.StatusNotFound, gin.H{"error": "can't release session"})
}

// sessionBatch is how many sessions are read and encoded per lock and then
// written: it bounds the memory a listing takes and how long PFCP waits for it.
const sessionBatch = 100

// ListPfcpSessionsFiltered godoc
//
//	@Summary	If no parameters are given, list all PFCP sessions. If ip or teid is given, single session will be returned. If both ip and teid are given, it is possible to return two sessions.
//	@Tags		PFCP
//	@Produce	json
//	@Param		ip		query		string	false	"ip"
//	@Param		teid	query		int		false	"teid"
//	@Success	200		{object}	[]core.Session
//	@Failure	400		{string}	string	"Failed to parse IP or TEID"
//	@Router		/pfcp_sessions [get]
func (h *ApiHandler) listPfcpSessionsFiltered(c *gin.Context) {
	sIp := c.Query("ip")
	sTeid := c.Query("teid")

	// One pass over the sessions per filter; each returns at most one session
	// per PFCP connection. Without filters, one pass returns all of them.
	var filters []func(*core.Session) bool
	if sIp != "" {
		ip := net.ParseIP(sIp)
		if ip == nil {
			c.IndentedJSON(http.StatusBadRequest, "Failed to parse IP")
			return
		}
		filters = append(filters, sessionHasPDR(func(pdr core.SPDRInfo) bool { return pdr.Ipv4.Equal(ip) }))
	}
	if sTeid != "" {
		teid, err := strconv.ParseUint(sTeid, 10, 32)
		if err != nil {
			c.IndentedJSON(http.StatusBadRequest, "Failed to parse TEID")
			return
		}
		filters = append(filters, sessionHasPDR(func(pdr core.SPDRInfo) bool { return pdr.Teid == uint32(teid) }))
	}

	stream := newJSONStream(c)
	stream.raw("[")
	if len(filters) == 0 {
		for _, conn := range h.sortedPFCPSrv() {
			stream.sessions(conn, nil)
		}
	}
	for _, filter := range filters {
		for _, conn := range h.sortedPFCPSrv() {
			stream.sessions(conn, filter)
		}
	}
	stream.raw("]")
	stream.flush()
}

func sessionHasPDR(match func(core.SPDRInfo) bool) func(*core.Session) bool {
	return func(session *core.Session) bool {
		for _, pdr := range session.PDRs {
			if match(pdr) {
				return true
			}
		}
		return false
	}
}

// sortedPFCPSrv returns the PFCP connections in a fixed order.
func (h *ApiHandler) sortedPFCPSrv() []*core.PfcpConnection {
	srv := h.GetPFCPSrv()
	conns := make([]*core.PfcpConnection, 0, len(srv))
	for _, name := range slices.Sorted(maps.Keys(srv)) {
		conns = append(conns, srv[name])
	}
	return conns
}

// jsonStream writes a JSON response piece by piece. After an error (the client
// is gone), it writes nothing more.
type jsonStream struct {
	c     *gin.Context
	buf   bytes.Buffer
	first bool // no list element written yet
	err   error
}

func newJSONStream(c *gin.Context) *jsonStream {
	c.Header("Content-Type", "application/json; charset=utf-8")
	c.Status(http.StatusOK)
	return &jsonStream{c: c, first: true}
}

func (s *jsonStream) raw(text string) {
	s.buf.WriteString(text)
}

// element adds v to the current list.
func (s *jsonStream) element(v any) {
	if !s.first {
		s.buf.WriteByte(',')
	}
	s.first = false
	b, err := json.Marshal(v)
	if err != nil {
		s.err = err
		return
	}
	s.buf.Write(b)
}

func (s *jsonStream) flush() {
	if s.err == nil {
		_, s.err = s.c.Writer.Write(s.buf.Bytes())
		s.c.Writer.Flush()
	}
	s.buf.Reset()
}

// sessions adds the sessions of conn, or only the first one filter accepts.
func (s *jsonStream) sessions(conn *core.PfcpConnection, filter func(*core.Session) bool) {
	for refs := range slices.Chunk(conn.SessionRefs(), sessionBatch) {
		found := false
		conn.ReadSessions(refs, func(_ core.SessionRef, session *core.Session) bool {
			if filter == nil {
				s.element(session)
				return s.err == nil
			}
			if found = filter(session); found {
				s.element(session)
			}
			return !found
		})
		s.flush() // without the lock: the client may be slow
		if found || s.err != nil || s.c.Request.Context().Err() != nil {
			return
		}
	}
}
