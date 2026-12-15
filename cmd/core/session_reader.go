// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC

package core

import (
	"cmp"
	"slices"
)

// Read access to associations and sessions for goroutines other than Run (REST
// API, metrics). Run changes them while it holds stateMutex. Readers hold it
// for reading, for a few sessions at a time, so that a listing of many
// sessions or a slow client doesn't hold up PFCP.

// SessionRef names a session: the address of its association and its local SEID.
type SessionRef struct {
	Association string
	SEID        uint64
}

// AssociationInfo describes an association without its sessions.
type AssociationInfo struct {
	ID               string
	Addr             string
	NextSessionID    uint64
	NextSequenceID   uint32
	HeartbeatsActive bool
}

// Associations lists the associations in order of address.
func (connection *PfcpConnection) Associations() []AssociationInfo {
	connection.stateMutex.RLock()
	defer connection.stateMutex.RUnlock()

	infos := make([]AssociationInfo, 0, len(connection.NodeAssociations))
	for _, association := range connection.NodeAssociations {
		association.Lock() // the heartbeat goroutine takes sequence numbers too
		nextSequenceID := association.NextSequenceID
		association.Unlock()
		infos = append(infos, AssociationInfo{
			ID:               association.ID,
			Addr:             association.Addr,
			NextSessionID:    association.NextSessionID,
			NextSequenceID:   nextSequenceID,
			HeartbeatsActive: association.HeartbeatsActive,
		})
	}
	slices.SortFunc(infos, func(a, b AssociationInfo) int { return cmp.Compare(a.Addr, b.Addr) })
	return infos
}

// SessionRefs lists the sessions of all associations, in order of association
// address and SEID.
func (connection *PfcpConnection) SessionRefs() []SessionRef {
	connection.stateMutex.RLock()
	count := 0
	for _, association := range connection.NodeAssociations {
		count += len(association.Sessions)
	}
	refs := make([]SessionRef, 0, count)
	for addr, association := range connection.NodeAssociations {
		for seid := range association.Sessions {
			refs = append(refs, SessionRef{Association: addr, SEID: seid})
		}
	}
	connection.stateMutex.RUnlock()

	slices.SortFunc(refs, func(a, b SessionRef) int {
		return cmp.Or(cmp.Compare(a.Association, b.Association), cmp.Compare(a.SEID, b.SEID))
	})
	return refs
}

// ReadSessions calls read for each session in refs that still exists, until it
// returns false. PFCP waits until ReadSessions returns, so refs should be a
// small part of a long list. read must not keep or change the session.
func (connection *PfcpConnection) ReadSessions(refs []SessionRef, read func(SessionRef, *Session) bool) {
	connection.stateMutex.RLock()
	defer connection.stateMutex.RUnlock()

	for _, ref := range refs {
		association, ok := connection.NodeAssociations[ref.Association]
		if !ok {
			continue
		}
		if session, ok := association.Sessions[ref.SEID]; ok && !read(ref, session) {
			return
		}
	}
}
