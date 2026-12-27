// Package catalog renders Finding copy from embedded YAML files. Each entry
// maps to one check ID and declares one or more state-specific copy bundles
// (good / warn / bad / info). The check picks which state to render at
// runtime based on what it found.
//
// The catalog is the lever for iterating on user-facing copy without
// touching Go code. CI tests (step 9) assert that every check ID matches a
// catalog entry, every state the check renders exists in YAML, and every
// template parses against an empty Evidence.
package catalog

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"text/template"
	"time"

	"github.com/swiftmade/spar/scanner/finding"
	"github.com/swiftmade/spar/scanner/internal/mask"
	"gopkg.in/yaml.v3"
)

//go:embed data/*.yaml
var dataFS embed.FS

// Catalog is the loaded set of catalog entries.
type Catalog struct {
	entries map[string]*entry
}

// entry is one loaded YAML file. The states map holds copy per Status —
// "good", "bad", "warn", "info". A check picks the state at runtime; if
// it asks for a state that isn't defined, Render returns an error.
type entry struct {
	ID              string `yaml:"id"`
	Category        string `yaml:"category"`
	DefaultSeverity string `yaml:"default_severity"`
	// Tags is an open-ended label set the report renderer can branch on.
	// Today's only value is "extra-hardening" — checks that are real but
	// only meaningful under special circumstances (DNSSEC, COOP/COEP/CORP,
	// CAA, clock-skew) and should be hidden from the baseline view so
	// they don't dilute findings that every site should act on.
	Tags   []string              `yaml:"tags,omitempty"`
	States map[string]*stateBody `yaml:"states"`
}

type stateBody struct {
	Severity string `yaml:"severity"` // optional override of entry default
	Title    string `yaml:"title"`
	Subtitle string `yaml:"subtitle"`
	Why      string `yaml:"why"`
	Fix      string `yaml:"fix"`
	// AIPrompt is the optional LLM-targeted fix prompt. When present it
	// renders into the Finding's AIPrompt field, surfaced separately from
	// the human-readable Fix block. Leave empty for findings that have
	// no code/config fix an LLM can reasonably perform.
	AIPrompt string `yaml:"ai_prompt"`

	titleTpl    *template.Template
	subtitleTpl *template.Template
	whyTpl      *template.Template
	fixTpl      *template.Template
	aiPromptTpl *template.Template
}

// Load parses every YAML file under data/. Errors at load time surface
// broken YAML and template syntax — these are build-time bugs and should
// never reach a running scan.
func Load() (*Catalog, error) {
	c := &Catalog{entries: map[string]*entry{}}
	err := fs.WalkDir(dataFS, "data", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(p, ".yaml") && !strings.HasSuffix(p, ".yml") {
			return nil
		}
		raw, err := dataFS.ReadFile(p)
		if err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}
		var e entry
		if err := yaml.Unmarshal(raw, &e); err != nil {
			return fmt.Errorf("parse %s: %w", p, err)
		}
		if e.ID == "" {
			return fmt.Errorf("%s: missing id", p)
		}
		if _, dup := c.entries[e.ID]; dup {
			return fmt.Errorf("%s: duplicate id %q", p, e.ID)
		}
		if len(e.States) == 0 {
			return fmt.Errorf("%s: no states defined for %q", p, e.ID)
		}
		for name, sb := range e.States {
			if err := sb.compile(e.ID + ":" + name); err != nil {
				return err
			}
		}
		c.entries[e.ID] = &e
		return nil
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *stateBody) compile(name string) error {
	var err error
	if s.titleTpl, err = parseTpl(name+":title", s.Title); err != nil {
		return err
	}
	if s.subtitleTpl, err = parseTpl(name+":subtitle", s.Subtitle); err != nil {
		return err
	}
	if s.whyTpl, err = parseTpl(name+":why", s.Why); err != nil {
		return err
	}
	if s.fixTpl, err = parseTpl(name+":fix", s.Fix); err != nil {
		return err
	}
	if s.aiPromptTpl, err = parseTpl(name+":ai_prompt", s.AIPrompt); err != nil {
		return err
	}
	return nil
}

func parseTpl(name, body string) (*template.Template, error) {
	if body == "" {
		return nil, nil
	}
	t, err := template.New(name).Option("missingkey=zero").Parse(body)
	if err != nil {
		return nil, fmt.Errorf("template %s: %w", name, err)
	}
	return t, nil
}

// IDs returns every loaded entry ID, sorted. Used by sanity tests.
func (c *Catalog) IDs() []string {
	out := make([]string, 0, len(c.entries))
	for id := range c.entries {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// States returns the set of states defined for id, sorted. Empty if no entry.
func (c *Catalog) States(id string) []string {
	e, ok := c.entries[id]
	if !ok {
		return nil
	}
	out := make([]string, 0, len(e.States))
	for s := range e.States {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Has reports whether a catalog entry exists for id.
func (c *Catalog) Has(id string) bool {
	_, ok := c.entries[id]
	return ok
}

// Render produces a Finding for id at the given catalog state, with copy
// rendered against evidence. The returned Finding has CheckID and
// DetectedAt set by the engine — callers should not stamp them. Severity
// comes from the state's `severity` field if set, else the entry's
// `default_severity`. Outcome is auto-derived from the state.
func (c *Catalog) Render(id string, state finding.State, evidence finding.Evidence) (finding.Finding, error) {
	e, ok := c.entries[id]
	if !ok {
		return finding.Finding{}, fmt.Errorf("catalog: no entry for %q", id)
	}
	stateKey := string(state)
	sb, ok := e.States[stateKey]
	if !ok {
		return finding.Finding{}, fmt.Errorf("catalog: entry %q has no state %q (have %v)", id, stateKey, c.States(id))
	}

	title, err := renderTpl(sb.titleTpl, sb.Title, evidence)
	if err != nil {
		return finding.Finding{}, fmt.Errorf("render %s/%s title: %w", id, stateKey, err)
	}
	subtitle, err := renderTpl(sb.subtitleTpl, sb.Subtitle, evidence)
	if err != nil {
		return finding.Finding{}, fmt.Errorf("render %s/%s subtitle: %w", id, stateKey, err)
	}
	why, err := renderTpl(sb.whyTpl, sb.Why, evidence)
	if err != nil {
		return finding.Finding{}, fmt.Errorf("render %s/%s why: %w", id, stateKey, err)
	}
	fix, err := renderTpl(sb.fixTpl, sb.Fix, evidence)
	if err != nil {
		return finding.Finding{}, fmt.Errorf("render %s/%s fix: %w", id, stateKey, err)
	}
	aiPrompt, err := renderTpl(sb.aiPromptTpl, sb.AIPrompt, evidence)
	if err != nil {
		return finding.Finding{}, fmt.Errorf("render %s/%s ai_prompt: %w", id, stateKey, err)
	}
	fix, aiPrompt = normalizeRemediation(fix, aiPrompt, evidence)
	why, aiPrompt = explainMasked(why), explainMasked(aiPrompt)

	severity := strings.TrimSpace(sb.Severity)
	if severity == "" {
		severity = strings.TrimSpace(e.DefaultSeverity)
	}
	if severity == "" {
		// Sensible default: good/info → info severity; warn → medium; bad → high.
		switch state {
		case finding.StateGood, finding.StateInfo:
			severity = string(finding.SeverityInfo)
		case finding.StateWarn:
			severity = string(finding.SeverityMedium)
		case finding.StateBad:
			severity = string(finding.SeverityHigh)
		default:
			severity = string(finding.SeverityMedium)
		}
	}

	return finding.Finding{
		CatalogID:  id,
		Outcome:    finding.OutcomeFor(state),
		State:      state,
		Severity:   finding.Severity(severity),
		Category:   e.Category,
		Tags:       e.Tags,
		Title:      title,
		Subtitle:   subtitle,
		WhyMatters: why,
		FixPrompt:  fix,
		AIPrompt:   aiPrompt,
		Evidence:   evidence,
		DetectedAt: time.Now().UTC(),
	}, nil
}

// MaskedNote ends every text in which a value was masked. Without it, people
// take it that the site hides the value, and do not replace it.
const MaskedNote = "spar put " + mask.Masked + " in place of values it hides here. The site itself shows them in full."

func explainMasked(text string) string {
	if !strings.Contains(text, mask.Masked) {
		return text
	}
	return strings.TrimRight(text, "\n") + "\n\n" + MaskedNote
}

func renderTpl(t *template.Template, fallback string, ev finding.Evidence) (string, error) {
	if t == nil {
		return fallback, nil
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, ev); err != nil {
		return "", err
	}
	return buf.String(), nil
}
