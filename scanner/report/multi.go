package report

// Multi fans events out to a list of reporters. OnEvent is sequential across
// reporters so a slow one delays the next — wrap slow reporters in their own
// async buffer (like Webhook does) if that matters.
type Multi struct {
	Reporters []Reporter
}

// NewMulti returns a Multi over the given reporters. Nils are dropped.
func NewMulti(rs ...Reporter) *Multi {
	out := make([]Reporter, 0, len(rs))
	for _, r := range rs {
		if r != nil {
			out = append(out, r)
		}
	}
	return &Multi{Reporters: out}
}

func (m *Multi) OnEvent(e Event) {
	for _, r := range m.Reporters {
		r.OnEvent(e)
	}
}

// Close calls Close on every reporter that implements ReporterCloser. The
// first error encountered is returned, but all reporters are still closed.
func (m *Multi) Close() error {
	var firstErr error
	for _, r := range m.Reporters {
		if c, ok := r.(ReporterCloser); ok {
			if err := c.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}
