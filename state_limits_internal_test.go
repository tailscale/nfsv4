// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package nfsv4

import (
	"fmt"
	"testing"
	"time"

	"github.com/tailscale/nfsv4/internal/xdr"
)

type limitStubFS struct {
	FS
	opens  int
	closes int
	onOpen func()
}

func (f *limitStubFS) GetAttr(r *Request, fh FileHandle, want AttrMask) (*Attrs, error) {
	return &Attrs{Type: TypeReg, FileID: 2, Mode: 0o644, Size: 10, Change: 1}, nil
}

func (f *limitStubFS) Open(r *Request, fh FileHandle, attrs *Attrs) error {
	f.opens++
	if f.onOpen != nil {
		f.onOpen()
	}
	return nil
}

func (f *limitStubFS) Close(fh FileHandle) {
	f.closes++
}

func newStateLimitCompound(fs FS) (*compound, *stateManager, *client) {
	s := &Server{
		FS:           fs,
		LeaseTime:    90 * time.Second,
		ClientExpiry: time.Hour,
		MaxIO:        1 << 20,
		epoch:        1,
	}
	m := newStateManager(s)
	cl := newClient(m.newClientID())
	cl.confirmed = true
	m.clients[cl.id] = cl
	c := &conn{srv: s}
	sess := &session{
		id:          m.newSessionID(),
		client:      cl,
		backGranted: true,
		backConns:   []*conn{c},
		minor:       1,
	}
	m.sessions[sess.id] = sess
	cl.sessions[sess.id] = sess
	cp := &compound{
		s:     s,
		c:     c,
		m:     m,
		sess:  sess,
		cl:    cl,
		minor: 1,
		curFH: FileHandle("file-1"),
	}
	return cp, m, cl
}

func TestDelegationLimitPerClient(t *testing.T) {
	cp, m, cl := newStateLimitCompound(&limitStubFS{})

	// Fill half with active delegations and half with revoked delegations.
	m.mu.Lock()
	activeCount := maxDelegsPerClient / 2
	revokedCount := maxDelegsPerClient - activeCount
	var firstActive *delegState
	for i := range activeCount {
		fh := FileHandle(fmt.Sprintf("active-%d", i))
		d, why := cp.grantDelegLocked(fh, false, Delegation{Grant: true}, 0)
		if d == nil || why != 0 {
			m.mu.Unlock()
			t.Fatalf("grant active %d failed: d=%v why=%d", i, d, why)
		}
		if i == 0 {
			firstActive = d
		}
	}
	for i := range revokedCount {
		fh := FileHandle(fmt.Sprintf("revoked-%d", i))
		d, why := cp.grantDelegLocked(fh, false, Delegation{Grant: true}, 0)
		if d == nil || why != 0 {
			m.mu.Unlock()
			t.Fatalf("grant revoked %d failed: d=%v why=%d", i, d, why)
		}
		m.revokeDelegLocked(d)
	}

	// At the per-client cap, granting another delegation must fail with wndResource.
	if len(cl.delegs) != activeCount || len(cl.revoked) != revokedCount {
		m.mu.Unlock()
		t.Fatalf("delegation counts = (%d active, %d revoked); want (%d, %d)",
			len(cl.delegs), len(cl.revoked), activeCount, revokedCount)
	}
	if d, why := cp.grantDelegLocked(FileHandle("overflow"), false, Delegation{Grant: true}, 0); d != nil || why != wndResource {
		m.mu.Unlock()
		t.Fatalf("overflow grant = (%v, %d); want (nil, %d)", d, why, wndResource)
	}

	// Removing one active delegation frees room for another grant.
	m.removeDelegLocked(firstActive)
	if d, why := cp.grantDelegLocked(FileHandle("after-remove"), false, Delegation{Grant: true}, 0); d == nil || why != 0 {
		m.mu.Unlock()
		t.Fatalf("grant after remove = (%v, %d); want non-nil, 0", d, why)
	}
	m.mu.Unlock()
}

func TestGlobalStateLimit(t *testing.T) {
	fs := &limitStubFS{}
	cp, m, cl := newStateLimitCompound(fs)

	// Open one file for LOCK testing before filling m.states globally.
	var openArg, openRes xdr.Encoder
	openArg.Uint32(0)
	openArg.Uint32(shareAccessRead)
	openArg.Uint32(0)
	openArg.Uint64(0)
	openArg.String("initial-open")
	openArg.Uint32(opentypeNoCreate)
	openArg.Uint32(claimFH)
	if st := cp.opOpen(xdr.NewDecoder(openArg.Bytes()), &openRes); st != OK {
		t.Fatalf("initial OPEN = %v; want OK", st)
	}
	openSID := decodeStateID(xdr.NewDecoder(openRes.Bytes()))

	// Populate m.states up to maxStates with entries belonging to another client.
	other := newClient(m.newClientID())
	for len(m.states) < maxStates {
		id := m.newOther()
		m.states[id] = &openState{other: id, client: other}
	}

	// OPEN with a new owner must fail with ErrNoSpc without calling Opener.Open.
	opensBefore := fs.opens
	var arg, res xdr.Encoder
	arg.Uint32(0)
	arg.Uint32(shareAccessRead)
	arg.Uint32(0)
	arg.Uint64(0)
	arg.String("blocked-open")
	arg.Uint32(opentypeNoCreate)
	arg.Uint32(claimFH)
	if st := cp.opOpen(xdr.NewDecoder(arg.Bytes()), &res); st != ErrNoSpc {
		t.Fatalf("OPEN at global limit = %v; want ErrNoSpc", st)
	}
	if fs.opens != opensBefore {
		t.Fatalf("Opener.Open called at global limit: %d -> %d", opensBefore, fs.opens)
	}

	// LOCK with a new owner must fail with ErrNoSpc.
	var lockArg, lockRes xdr.Encoder
	lockArg.Uint32(lockTypeRead)
	lockArg.Bool(false)
	lockArg.Uint64(0)
	lockArg.Uint64(10)
	lockArg.Bool(true)
	lockArg.Uint32(0)
	encodeStateID(&lockArg, openSID)
	lockArg.Uint32(0)
	lockArg.Uint64(0)
	lockArg.String("blocked-lock")
	if st := cp.opLock(xdr.NewDecoder(lockArg.Bytes()), &lockRes); st != ErrNoSpc {
		t.Fatalf("LOCK at global limit = %v; want ErrNoSpc", st)
	}

	// Delegation grant must return wndResource at the global limit.
	m.mu.Lock()
	if d, why := cp.grantDelegLocked(FileHandle("blocked-deleg"), false, Delegation{Grant: true}, 0); d != nil || why != wndResource {
		m.mu.Unlock()
		t.Fatalf("grantDelegLocked at global limit = (%v, %d); want (nil, %d)", d, why, wndResource)
	}
	m.mu.Unlock()

	// Free one global state, then fill it while opOpen is inside Opener.Open.
	// opOpen must reject with ErrNoSpc and call Opener.Close to balance Open.
	for k, v := range m.states {
		if os, ok := v.(*openState); ok && os.client == other {
			delete(m.states, k)
			break
		}
	}
	closesBefore := fs.closes
	fs.onOpen = func() {
		id := m.newOther()
		m.states[id] = &openState{other: id, client: other}
	}
	var raceArg, raceRes xdr.Encoder
	raceArg.Uint32(0)
	raceArg.Uint32(shareAccessRead)
	raceArg.Uint32(0)
	raceArg.Uint64(0)
	raceArg.String("raced-open")
	raceArg.Uint32(opentypeNoCreate)
	raceArg.Uint32(claimFH)
	if st := cp.opOpen(xdr.NewDecoder(raceArg.Bytes()), &raceRes); st != ErrNoSpc {
		t.Fatalf("raced OPEN = %v; want ErrNoSpc", st)
	}
	if fs.closes != closesBefore+1 {
		t.Fatalf("Opener.Close calls after raced OPEN = %d; want %d", fs.closes, closesBefore+1)
	}
	if len(cl.opens) != 1 {
		t.Fatalf("len(cl.opens) = %d; want 1", len(cl.opens))
	}
}
