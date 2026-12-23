package report

import (
	"encoding/json"
	"os"
	"sync"
)

// JSONFile buffers every Event and writes a single JSON document at Close.
// Use this when you want one self-contained report file, not a stream.
type JSONFile struct {
	mu     sync.Mutex
	path   string
	events []Event
}

func NewJSONFile(path string) *JSONFile {
	return &JSONFile{path: path}
}

func (r *JSONFile) OnEvent(e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *JSONFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, err := os.Create(r.path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		SchemaVersion int     `json:"schema_version"`
		Events        []Event `json:"events"`
	}{
		SchemaVersion: SchemaVersion,
		Events:        r.events,
	})
}
