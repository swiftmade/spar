import { type FormEvent, useState } from 'react';
import { api, type LicenseRules } from './api';
import { Dialog } from './primitives';
import { useAction } from './queries';

const USES: Array<[LicenseRules['use'], string, string]> = [
  ['distribution', 'We give it to them', 'An app, a download, a device, or code handed to a client. Points out GPL and AGPL-like licenses.'],
  ['network', 'They use it over the internet', 'A web app or API on your own servers. Points out AGPL-like licenses only.'],
  ['none', 'It doesn’t matter here', 'Internal, or open source itself. Points out only what you don’t allow below.'],
];

const list = (text: string) => text.split(/[,\n]/).map((l) => l.trim()).filter(Boolean);

/** Which licenses are a problem in this project. */
export function LicenseRulesDialog({ project, onClose }: { project: { id: number; name: string; licenses: LicenseRules }; onClose: () => void }) {
  const [use, setUse] = useState(project.licenses.use);
  const [allowed, setAllowed] = useState(project.licenses.allowed.join(', '));
  const [denied, setDenied] = useState(project.licenses.denied.join(', '));
  const save = useAction(() => api.setLicenses(project.id, { use, allowed: list(allowed), denied: list(denied) }));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate(undefined, { onSuccess: onClose });
  };
  return (
    <Dialog title={`License rules for ${project.name}`} onClose={onClose}>
      <form className="step" onSubmit={submit}>
        <fieldset className="options">
          <legend>How do people get this software?</legend>
          {USES.map(([id, label, text]) => (
            <label key={id}>
              <input type="radio" name="use" checked={use === id} onChange={() => setUse(id)} />
              <span>
                {label}
                <span className="hint">{text}</span>
              </span>
            </label>
          ))}
        </fieldset>
        <label className="field">
          <span>Always fine</span>
          <input placeholder="GPL-2.0-only" value={allowed} onChange={(e) => setAllowed(e.target.value)} />
        </label>
        <label className="field">
          <span>Not allowed</span>
          <input placeholder="SSPL, BUSL-1.1" value={denied} onChange={(e) => setDenied(e.target.value)} />
        </label>
        <p className="hint">SPDX names, separated by commas. A family name covers all its versions: GPL means GPL-2.0-only, GPL-3.0-or-later and the rest. A repository in several projects follows the strictest.</p>
        <button className="primary" disabled={save.isPending}>
          Save
        </button>
        {save.error && <p className="notice bad">{save.error.message.replace(/^(allowed|denied): /, '')}</p>}
      </form>
    </Dialog>
  );
}
