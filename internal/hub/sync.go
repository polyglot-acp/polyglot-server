package hub

import (
	"strings"

	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

const (
	defaultDeltaRingCap   = 256
	defaultIdempotencyCap = 512
)

type replayStatus int

const (
	replayNeedSnapshot replayStatus = iota
	replayUpToDate
	replayDeltas
)

type cachedDelta struct {
	seq int64
	env protocol.Envelope
}

// deltaRing retains the most recent contiguous session.delta frames for one session
// so short disconnects and backpressure drops can catch up via `fromSeq` without
// round-tripping a full session.snapshot.
type deltaRing struct {
	cap       int
	entries   []cachedDelta
	latestSeq int64
}

func newDeltaRing(capacity int) *deltaRing {
	if capacity <= 0 {
		capacity = defaultDeltaRingCap
	}
	return &deltaRing{
		cap:     capacity,
		entries: make([]cachedDelta, 0, min(capacity, 32)),
	}
}

func (r *deltaRing) Record(seq int64, env protocol.Envelope) {
	if seq <= 0 {
		return
	}
	if seq > r.latestSeq {
		r.latestSeq = seq
	}
	if len(r.entries) >= r.cap {
		copy(r.entries, r.entries[1:])
		r.entries = r.entries[:len(r.entries)-1]
	}
	r.entries = append(r.entries, cachedDelta{seq: seq, env: env})
}

func (r *deltaRing) ReplaySince(fromSeq int64) (replayStatus, []protocol.Envelope) {
	if r == nil || r.latestSeq == 0 || fromSeq < 0 || fromSeq > r.latestSeq {
		return replayNeedSnapshot, nil
	}
	if fromSeq == r.latestSeq {
		return replayUpToDate, nil
	}
	if len(r.entries) == 0 || fromSeq+1 < r.entries[0].seq {
		return replayNeedSnapshot, nil
	}

	var missed []protocol.Envelope
	expected := fromSeq + 1
	for _, item := range r.entries {
		if item.seq < expected {
			continue
		}
		if item.seq != expected {
			return replayNeedSnapshot, nil
		}
		missed = append(missed, item.env)
		expected++
	}
	if len(missed) == 0 {
		return replayNeedSnapshot, nil
	}
	return replayDeltas, missed
}

// idempotencyWindow deduplicates retried clientMessageId keys across a bounded FIFO window.
type idempotencyWindow struct {
	cap   int
	order []string
	seen  map[string]struct{}
}

func newIdempotencyWindow(capacity int) *idempotencyWindow {
	if capacity <= 0 {
		capacity = defaultIdempotencyCap
	}
	return &idempotencyWindow{
		cap:   capacity,
		order: make([]string, 0, min(capacity, 64)),
		seen:  make(map[string]struct{}),
	}
}

// Contains reports whether key is currently recorded in the deduplication window.
func (w *idempotencyWindow) Contains(key string) bool {
	if w == nil {
		return false
	}
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return false
	}
	_, exists := w.seen[trimmed]
	return exists
}

// CheckAndRecord returns true when key is fresh and records it; returns false for duplicates.
func (w *idempotencyWindow) CheckAndRecord(key string) bool {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return true
	}
	if _, exists := w.seen[trimmed]; exists {
		return false
	}
	if len(w.order) >= w.cap {
		evicted := w.order[0]
		copy(w.order, w.order[1:])
		w.order = w.order[:len(w.order)-1]
		delete(w.seen, evicted)
	}
	w.seen[trimmed] = struct{}{}
	w.order = append(w.order, trimmed)
	return true
}

// Remove deletes key from the deduplication window if present (for example,
// when a forwarded prompt cannot be enqueued onto a closing target node).
func (w *idempotencyWindow) Remove(key string) {
	if w == nil {
		return
	}
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return
	}
	if _, exists := w.seen[trimmed]; !exists {
		return
	}
	delete(w.seen, trimmed)
	for i, item := range w.order {
		if item == trimmed {
			copy(w.order[i:], w.order[i+1:])
			w.order = w.order[:len(w.order)-1]
			break
		}
	}
}
