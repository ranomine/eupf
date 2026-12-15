// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC

package rest

import (
	"encoding/json"
	"net/http"
	"slices"

	"github.com/edgecomllc/eupf/cmd/core"
	"github.com/gin-gonic/gin"
)

type NodeAssociationDescription struct {
	ID   string
	Addr string
}

// ListPfcpAssociations godoc
//
//	@Summary		List PFCP associations
//	@Description	List PFCP associations
//	@Tags			PFCP
//	@Produce		json
//	@Success		200	{object}	NodeAssociationDescription
//	@Router			/pfcp_associations [get]
func (h *ApiHandler) listPfcpAssociations(c *gin.Context) {

	nodeAssociationsList := []NodeAssociationDescription{}

	for _, c := range h.GetPFCPSrv() {
		for _, v := range c.Associations() {
			nodeAssociationsList = append(nodeAssociationsList, NodeAssociationDescription{
				ID:   v.ID,
				Addr: v.Addr})
		}
	}
	c.IndentedJSON(http.StatusOK, nodeAssociationsList)
}

// NodeAssociationFull is an association with its sessions by local SEID.
type NodeAssociationFull struct {
	core.AssociationInfo
	Sessions map[uint64]json.RawMessage `swaggertype:"object"`
}

// ListPfcpAssociationsFull godoc
//
//	@Summary		List PFCP associations
//	@Description	List PFCP associations with their sessions
//	@Tags			PFCP
//	@Produce		json
//	@Success		200	{object}	map[string]NodeAssociationFull
//	@Router			/pfcp_associations/full [get]
func (h *ApiHandler) listPfcpAssociationsFull(c *gin.Context) {
	associations := map[string]NodeAssociationFull{}
	for _, conn := range h.sortedPFCPSrv() {
		for _, info := range conn.Associations() {
			associations[info.Addr] = NodeAssociationFull{AssociationInfo: info, Sessions: map[uint64]json.RawMessage{}}
		}
		for refs := range slices.Chunk(conn.SessionRefs(), sessionBatch) {
			var err error
			conn.ReadSessions(refs, func(ref core.SessionRef, session *core.Session) bool {
				var b []byte
				if b, err = json.Marshal(session); err == nil {
					if association, ok := associations[ref.Association]; ok {
						association.Sessions[session.LocalSEID] = b
					}
				}
				return err == nil
			})
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
		}
	}

	c.JSON(http.StatusOK, associations)
}

func (h *ApiHandler) pfcpAssociationRelease(c *gin.Context) {
	h.associationReleaseChan <- struct{}{}

	c.Status(http.StatusNoContent)
}
