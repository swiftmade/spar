import { type FormEvent, useState } from 'react';
import { api, type Issue } from './api';
import { targets, useDecisions } from './decisions';
import { Dialog, inline } from './primitives';

/** Marks issues fixed, with an optional note on how. The next scan checks it either way. */
export function MarkFixedDialog({ issues, onClose, onDone }: { issues: Issue[]; onClose: () => void; onDone?: () => void }) {
  const [note, setNote] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const { decide } = useDecisions();
  const many = issues.length > 1;
  // The daily scan does not look for what a pentest found.
  const next = issues.every((i) => i.findings.every((f) => f.tool === 'nuclei')) ? 'pentest' : 'scan';
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError('');
    try {
      await decide({
        issues,
        save: () => api.decide(targets(issues), { action: 'fixed', ...(note.trim() ? { note } : {}) }),
        done: `Marked ${many ? `${issues.length} issues` : '1 issue'} fixed. The next ${next} checks ${many ? 'them' : 'it'}.`,
        undo: true,
      });
      onClose();
      onDone?.();
    } catch (e) {
      setSaving(false);
      setError((e as Error).message);
    }
  };
  return (
    <Dialog title={many ? `Mark ${issues.length} issues fixed` : 'Mark fixed'} onClose={onClose}>
      <form className="decision" onSubmit={submit}>
        {!many && <p>{inline(issues[0].title)}</p>}
        <label className="field">
          <span>
            {many ? 'How were they fixed?' : 'How was it fixed?'} <span className="hint">Optional</span>
          </span>
          <textarea
            autoFocus
            rows={3}
            maxLength={2000}
            placeholder="A link to the commit or pull request, or what you changed"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && (e.metaKey || e.ctrlKey) && e.currentTarget.form?.requestSubmit()}
          />
        </label>
        <p className="hint">The next {next} checks {many ? 'them. Whatever is still there opens again' : 'it. If the problem is still there, it opens again'}, with your note.</p>
        {error && <p className="notice bad">{error}</p>}
        <div className="dialog-actions">
          <button type="button" className="ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="primary" disabled={saving}>
            {saving ? 'Saving…' : 'Mark fixed'}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

/** A note as written, with its web links clickable. */
export function Note({ text }: { text: string }) {
  return (
    <em className="note">
      {text.split(/(https?:\/\/[^\s<>"]*[^\s<>".,;:!?)])/).map((part, i) =>
        i % 2 ? (
          <a key={i} href={part} target="_blank" rel="noreferrer">
            {part}
          </a>
        ) : (
          part
        ),
      )}
    </em>
  );
}
