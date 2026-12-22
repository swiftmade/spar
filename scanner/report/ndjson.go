package report

import (
	"bufio"
	"encoding/json"
	"io"
	"sync"
)

// NDJSON writes one JSON-encoded Event per line to the wrapped Writer.
// Safe for concurrent OnEvent calls — the engine serializes already, but
// the mutex makes this safe to share across scans too.
type NDJSON struct {
	mu sync.Mutex
	w  *bufio.Writer
	c  io.Closer // underlying closer if the Writer also implements Closer
}

// NewNDJSON wraps w. If w is also an io.Closer, Close() will flush and close.
func NewNDJSON(w io.Writer) *NDJSON {
	r := &NDJSON{w: bufio.NewWriter(w)}
	if c, ok := w.(io.Closer); ok {
		r.c = c
	}
	return r
}

// OnEvent encodes one event followed by a newline. Errors are intentionally
// swallowed — a reporter that crashes the scan on a transient write failure
// is worse than a missed line. Future: optional onError callback.
func (r *NDJSON) OnEvent(e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	_, _ = r.w.Write(b)
	_ = r.w.WriteByte('\n')
	_ = r.w.Flush()
}

func (r *NDJSON) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.w.Flush(); err != nil {
		return err
	}
	if r.c != nil {
		return r.c.Close()
	}
	return nil
}
