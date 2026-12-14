// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package nfsv4_test

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/tailscale/nfsv4"
	"github.com/tailscale/nfsv4/internal/nfs4client"
	"github.com/tailscale/nfsv4/internal/xdr"
)

type countingOpenerFS struct {
	nfsv4.FS
	opens  atomic.Int64
	closes atomic.Int64

	mu     sync.Mutex
	onOpen func()
}

func (f *countingOpenerFS) Open(r *nfsv4.Request, fh nfsv4.FileHandle, attrs *nfsv4.Attrs) error {
	f.opens.Add(1)
	f.mu.Lock()
	fn := f.onOpen
	f.mu.Unlock()
	if fn != nil {
		fn()
	}
	return nil
}

func (f *countingOpenerFS) Close(fh nfsv4.FileHandle) {
	f.closes.Add(1)
}

func encodeOpenFH(e *xdr.Encoder, owner string) {
	e.Uint32(0) // seqid
	e.Uint32(1) // share_access: READ
	e.Uint32(0) // share_deny: NONE
	e.Uint64(0) // owner clientid
	e.String(owner)
	e.Uint32(0) // OPEN4_NOCREATE
	e.Uint32(4) // CLAIM_FH
}

func encodeLockNewOwner(e *xdr.Encoder, openSID stateID, owner string) {
	e.Uint32(1)   // READ_LT
	e.Bool(false) // reclaim
	e.Uint64(0)   // offset
	e.Uint64(100) // length
	e.Bool(true)  // new_lock_owner
	e.Uint32(0)   // open_seqid
	openSID.encode(e)
	e.Uint32(0) // lock_seqid
	e.Uint64(0) // lock_owner clientid
	e.String(owner)
}

func encodeLockExisting(e *xdr.Encoder, lockSID stateID) {
	e.Uint32(1)   // READ_LT
	e.Bool(false) // reclaim
	e.Uint64(0)   // offset
	e.Uint64(100) // length
	e.Bool(false) // new_lock_owner
	lockSID.encode(e)
	e.Uint32(0) // lock_seqid
}

func lookupFileFH(t *testing.T, c *nfs4client.Client, name string) []byte {
	t.Helper()
	b, slot := c.Seq()
	lookupPath(b, name)
	b.Op(nfsv4.OpGetFH)
	r, err := c.DoSeq(b, slot)
	if err != nil {
		t.Fatal(err)
	}
	skipLookups(t, r, 1)
	must(t, r, nfsv4.OpGetFH)
	fh := r.D.Opaque(128)
	if err := r.D.Err(); err != nil {
		t.Fatal(err)
	}
	return fh
}

func TestOpenLimitPerClient(t *testing.T) {
	const maxOpens = 4096

	fs := &countingOpenerFS{FS: newTestTree()}
	srv := &nfsv4.Server{FS: fs}
	c := newSessionClient(t, srv, false)
	fh := lookupFileFH(t, c, "hello.txt")

	// Open files with distinct owners up to the per-client limit.
	var firstSID stateID
	const batch = 14
	for base := 0; base < maxOpens; base += batch {
		n := min(batch, maxOpens-base)
		b, slot := c.Seq()
		b.Op(nfsv4.OpPutFH).Opaque(fh)
		for i := range n {
			encodeOpenFH(b.Op(nfsv4.OpOpen), fmt.Sprintf("owner-%d", base+i))
		}
		r, err := c.DoSeq(b, slot)
		if err != nil {
			t.Fatal(err)
		}
		must(t, r, nfsv4.OpPutFH)
		for i := range n {
			must(t, r, nfsv4.OpOpen)
			sid, _ := decodeOpen(t, r.D)
			if base == 0 && i == 0 {
				firstSID = sid
			}
		}
	}

	if got := srv.Stats().Opens; got != maxOpens {
		t.Fatalf("Stats.Opens = %d; want %d", got, maxOpens)
	}
	if got := fs.opens.Load(); got != maxOpens {
		t.Fatalf("Opener.Open calls = %d; want %d", got, maxOpens)
	}

	// Opening with a new owner at the limit must fail with ErrNoSpc
	// without calling Opener.Open.
	b, slot := c.Seq()
	b.Op(nfsv4.OpPutFH).Opaque(fh)
	encodeOpenFH(b.Op(nfsv4.OpOpen), "owner-overflow")
	r, err := c.DoSeq(b, slot)
	if err != nil {
		t.Fatal(err)
	}
	must(t, r, nfsv4.OpPutFH)
	expect(t, r, nfsv4.OpOpen, nfsv4.ErrNoSpc)
	if got := fs.opens.Load(); got != maxOpens {
		t.Fatalf("Opener.Open called on rejected open: got %d, want %d", got, maxOpens)
	}
	if got := srv.Stats().Opens; got != maxOpens {
		t.Fatalf("Stats.Opens = %d; want %d", got, maxOpens)
	}

	// Reopening with an existing owner must still succeed at the limit.
	b, slot = c.Seq()
	b.Op(nfsv4.OpPutFH).Opaque(fh)
	encodeOpenFH(b.Op(nfsv4.OpOpen), "owner-0")
	r, err = c.DoSeq(b, slot)
	if err != nil {
		t.Fatal(err)
	}
	must(t, r, nfsv4.OpPutFH)
	must(t, r, nfsv4.OpOpen)
	firstSID, _ = decodeOpen(t, r.D)
	if got := srv.Stats().Opens; got != maxOpens {
		t.Fatalf("Stats.Opens after reopen = %d; want %d", got, maxOpens)
	}

	// Closing one open frees a slot for a new open.
	b, slot = c.Seq()
	b.Op(nfsv4.OpPutFH).Opaque(fh)
	ce := b.Op(nfsv4.OpClose)
	ce.Uint32(0)
	firstSID.encode(ce)
	r, err = c.DoSeq(b, slot)
	if err != nil {
		t.Fatal(err)
	}
	must(t, r, nfsv4.OpPutFH)
	must(t, r, nfsv4.OpClose)
	if got := fs.closes.Load(); got != 1 {
		t.Fatalf("Opener.Close calls = %d; want 1", got)
	}

	// Two concurrent opens racing for the last remaining slot must both
	// call Opener.Open, admit one, reject the other with ErrNoSpc, and
	// balance Open and Close calls.
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	fs.mu.Lock()
	fs.onOpen = func() {
		entered <- struct{}{}
		<-release
	}
	fs.mu.Unlock()

	results := make(chan nfsv4.Status, 2)
	for i := range 2 {
		owner := fmt.Sprintf("race-owner-%d", i)
		go func() {
			b, slot := c.Seq()
			b.Op(nfsv4.OpPutFH).Opaque(fh)
			encodeOpenFH(b.Op(nfsv4.OpOpen), owner)
			r, err := c.DoSeq(b, slot)
			if err != nil {
				t.Errorf("concurrent OPEN %s: %v", owner, err)
				results <- nfsv4.ErrServerFault
				return
			}
			if st, err := r.Next(nfsv4.OpPutFH); err != nil || st != nfsv4.OK {
				t.Errorf("concurrent PUTFH %s: st=%v err=%v", owner, st, err)
				results <- nfsv4.ErrServerFault
				return
			}
			st, err := r.Next(nfsv4.OpOpen)
			if err != nil {
				t.Errorf("concurrent OPEN next %s: %v", owner, err)
				results <- nfsv4.ErrServerFault
				return
			}
			results <- st
		}()
	}
	<-entered
	<-entered
	close(release)

	fs.mu.Lock()
	fs.onOpen = nil
	fs.mu.Unlock()

	var okCount, noSpcCount int
	for range 2 {
		switch st := <-results; st {
		case nfsv4.OK:
			okCount++
		case nfsv4.ErrNoSpc:
			noSpcCount++
		default:
			t.Fatalf("unexpected concurrent OPEN status: %v", st)
		}
	}
	if okCount != 1 || noSpcCount != 1 {
		t.Fatalf("concurrent OPEN results: ok=%d, noSpc=%d; want 1 each", okCount, noSpcCount)
	}
	if got := srv.Stats().Opens; got != maxOpens {
		t.Fatalf("Stats.Opens after race = %d; want %d", got, maxOpens)
	}
	if active := fs.opens.Load() - fs.closes.Load(); active != maxOpens {
		t.Fatalf("Opener active opens (opens %d - closes %d) = %d; want %d",
			fs.opens.Load(), fs.closes.Load(), active, maxOpens)
	}

	// Another client must remain unaffected by the first client's cap.
	c2 := dialTestServer(t, c.RemoteAddr())
	if err := c2.Setup(t.Name()+"-client2", false); err != nil {
		t.Fatal(err)
	}
	b, slot = c2.Seq()
	b.Op(nfsv4.OpPutFH).Opaque(fh)
	encodeOpenFH(b.Op(nfsv4.OpOpen), "c2-owner")
	r, err = c2.DoSeq(b, slot)
	if err != nil {
		t.Fatal(err)
	}
	must(t, r, nfsv4.OpPutFH)
	must(t, r, nfsv4.OpOpen)
}

func TestLockLimitPerClient(t *testing.T) {
	const maxLocks = 4096

	srv := &nfsv4.Server{FS: newTestTree()}
	c := newSessionClient(t, srv, false)

	// Open a file to hold locks against.
	b, slot := c.Seq()
	b.Op(nfsv4.OpPutRootFH)
	openArgs(b.Op(nfsv4.OpOpen), 1, "hello.txt")
	b.Op(nfsv4.OpGetFH)
	r, err := c.DoSeq(b, slot)
	if err != nil {
		t.Fatal(err)
	}
	must(t, r, nfsv4.OpPutRootFH)
	must(t, r, nfsv4.OpOpen)
	openSID, _ := decodeOpen(t, r.D)
	must(t, r, nfsv4.OpGetFH)
	fh := r.D.Opaque(128)

	// Acquire locks with distinct owners up to the per-client limit.
	var firstLockSID stateID
	const batch = 14
	for base := 0; base < maxLocks; base += batch {
		n := min(batch, maxLocks-base)
		b, slot := c.Seq()
		b.Op(nfsv4.OpPutFH).Opaque(fh)
		for i := range n {
			encodeLockNewOwner(b.Op(nfsv4.OpLock), openSID, fmt.Sprintf("lock-owner-%d", base+i))
		}
		r, err := c.DoSeq(b, slot)
		if err != nil {
			t.Fatal(err)
		}
		must(t, r, nfsv4.OpPutFH)
		for i := range n {
			must(t, r, nfsv4.OpLock)
			lsid := decodeStateID(r.D)
			if base == 0 && i == 0 {
				firstLockSID = lsid
			}
		}
	}

	if got := srv.Stats().Locks; got != maxLocks {
		t.Fatalf("Stats.Locks = %d; want %d", got, maxLocks)
	}

	// Acquiring a lock with a new owner at the limit must fail with ErrNoSpc.
	b, slot = c.Seq()
	b.Op(nfsv4.OpPutFH).Opaque(fh)
	encodeLockNewOwner(b.Op(nfsv4.OpLock), openSID, "lock-owner-overflow")
	r, err = c.DoSeq(b, slot)
	if err != nil {
		t.Fatal(err)
	}
	must(t, r, nfsv4.OpPutFH)
	expect(t, r, nfsv4.OpLock, nfsv4.ErrNoSpc)
	if got := srv.Stats().Locks; got != maxLocks {
		t.Fatalf("Stats.Locks = %d; want %d", got, maxLocks)
	}

	// Locking again with an existing lock owner must still succeed.
	b, slot = c.Seq()
	b.Op(nfsv4.OpPutFH).Opaque(fh)
	encodeLockNewOwner(b.Op(nfsv4.OpLock), openSID, "lock-owner-0")
	r, err = c.DoSeq(b, slot)
	if err != nil {
		t.Fatal(err)
	}
	must(t, r, nfsv4.OpPutFH)
	must(t, r, nfsv4.OpLock)
	firstLockSID = decodeStateID(r.D)

	// Locking with an existing lock stateid (new_lock_owner=false) must still succeed.
	b, slot = c.Seq()
	b.Op(nfsv4.OpPutFH).Opaque(fh)
	encodeLockExisting(b.Op(nfsv4.OpLock), firstLockSID)
	r, err = c.DoSeq(b, slot)
	if err != nil {
		t.Fatal(err)
	}
	must(t, r, nfsv4.OpPutFH)
	must(t, r, nfsv4.OpLock)
	firstLockSID = decodeStateID(r.D)

	// Freeing one lock stateid allows creating a new lock stateid.
	b, slot = c.Seq()
	firstLockSID.encode(b.Op(nfsv4.OpFreeStateID))
	b.Op(nfsv4.OpPutFH).Opaque(fh)
	encodeLockNewOwner(b.Op(nfsv4.OpLock), openSID, "lock-owner-replacement")
	r, err = c.DoSeq(b, slot)
	if err != nil {
		t.Fatal(err)
	}
	must(t, r, nfsv4.OpFreeStateID)
	must(t, r, nfsv4.OpPutFH)
	must(t, r, nfsv4.OpLock)
	if got := srv.Stats().Locks; got != maxLocks {
		t.Fatalf("Stats.Locks after replacement = %d; want %d", got, maxLocks)
	}

	// Closing the open stateid frees all locks associated with it.
	b, slot = c.Seq()
	b.Op(nfsv4.OpPutFH).Opaque(fh)
	ce := b.Op(nfsv4.OpClose)
	ce.Uint32(0)
	openSID.encode(ce)
	r, err = c.DoSeq(b, slot)
	if err != nil {
		t.Fatal(err)
	}
	must(t, r, nfsv4.OpPutFH)
	must(t, r, nfsv4.OpClose)
	if st := srv.Stats(); st.Opens != 0 || st.Locks != 0 {
		t.Fatalf("Stats after CLOSE: Opens=%d Locks=%d; want 0, 0", st.Opens, st.Locks)
	}
}
