import { type FormEvent, useState } from 'react';
import { api, type IgnoreScope, type Issue, type Justification } from './api';
import { targets, useDecisions } from './decisions';
import { Dialog, inline } from './primitives';

export const JUSTIFICATION_LABEL: Record<Justification, string> = {
  code_not_present: 'the vulnerable code isn’t in what we ship',
  code_not_reachable: 'the vulnerable code is never called',
  requires_configuration: 'it needs a setting we don’t use',
  requires_dependency: 'it needs a package we don’t have',
  requires_environment: 'it needs an environment we don’t run in',
  protected_by_compiler: 'the compiler prevents it',
  protected_at_runtime: 'the runtime prevents it',
  protected_at_perimeter: 'a firewall or proxy blocks it',
  protected_by_mitigating_control: 'another protection stops it',
};

interface Reach {
  scope: IgnoreScope;
  label: string;
  /** Exactly what it hides, one line each. */
  hides: string[];
}

const quoted = (title: string) => `“${title.replace(/\.$/, '')}”`;
/** "a, b and 3 more" */
const names = (all: string[]) => {
  const some = [...new Set(all)];
  return some.length > 3 ? `${some.slice(0, 2).join(', ')} and ${some.length - 2} more` : some.join(', ').replace(/, ([^,]*)$/, ' and $1');
};

/** What ignoring can cover (server: ignore-rules.ts). Leaked secrets: never further than their file. */
function reachesOf(issues: Issue[]): Reach[] {
  const packages = issues.filter((i) => i.kind === 'dependency');
  const secrets = issues.filter((i) => i.kind === 'secret' && i.file);
  const rules = issues.filter((i) => (i.kind === 'code' || i.kind === 'iac') && i.file);
  const rest = issues.length - packages.length - secrets.length - rules.length;
  const here = (of: Issue[]) => names(of.map((i) => i.asset.name));
  const now: Reach = { scope: 'issue', label: issues.length === 1 ? 'Only this issue' : `Only these ${issues.length} issues`, hides: ['If a scan finds something new, you will see it.'] };
  const future: Reach = {
    scope: 'asset',
    label: 'This, and what future scans find',
    hides: [
      ...(packages.length ? [`Any new vulnerability in ${names(packages.map((i) => String(i.findings[0].details.package)))}, in ${here(packages)}. You still see one that attackers are using.`] : []),
      ...(rules.length ? [`${names(rules.map((i) => quoted(i.title)))} in every file of ${here(rules)}, including places already found.`] : []),
      ...(secrets.length ? [`The same kind of secret in ${names(secrets.map((i) => i.file!))}. Secrets in other files still show up.`] : []),
      ...(rest && rest < issues.length ? [`For the other ${rest === 1 ? 'issue' : `${rest} issues`}, only what is there now.`] : []),
    ],
  };
  if (rest === issues.length) return [now];
  if (issues.length > 1 || packages.length) return [now, { ...future, label: issues.length > 1 ? 'These, and what future scans find' : future.label }];
  if (secrets.length) return [now, { ...future, scope: 'file', label: 'This kind of secret in this file' }];
  return [
    now,
    { scope: 'file', label: 'This rule in this file', hides: [`${quoted(issues[0].title)} anywhere in ${issues[0].file}, now and in future scans.`] },
    { scope: 'asset', label: 'This rule in the whole repository', hides: [`${quoted(issues[0].title)} in every file of ${issues[0].asset.name}, now and in future scans.`] },
  ];
}

const PERIODS = [
  [0, 'For good'],
  [14, 'For 2 weeks'],
  [30, 'For a month'],
  [90, 'For 3 months'],
] as const;

/** Why, how far and for how long to ignore issues; for a package, also that it does not affect us. */
export function IgnoreDialog({ issues, onClose, onDone }: { issues: Issue[]; onClose: () => void; onDone?: () => void }) {
  const single = issues.length === 1 ? issues[0] : null;
  // Said before, and lapsed: start from it.
  const before = single?.findings.find((f) => f.justification);
  const [reason, setReason] = useState((before ?? single?.findings.find((f) => f.ignoredUntil))?.ignoredReason ?? '');
  const [justification, setJustification] = useState<Justification | ''>(before?.justification ?? '');
  const [affecting, setAffecting] = useState<number[]>(before ? single!.findings.filter((f) => !f.justification).map((f) => f.id) : []);
  const [scope, setScope] = useState<IgnoreScope>('issue');
  const [days, setDays] = useState(0);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const { decide } = useDecisions();
  const reaches = reachesOf(issues);
  const chosen = single?.findings.filter((f) => !affecting.includes(f.id)).map((f) => f.id) ?? [];
  const many = issues.length > 1;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError('');
    const what = many ? `${issues.length} issues` : '1 issue';
    const until = days ? ` for ${PERIODS.find(([d]) => d === days)![1].replace(/^For /, '')}` : '';
    try {
      await (single && justification
        ? decide({
            issues,
            save: () => api.notAffected(single.asset.id, single.key, { reason, justification, findings: chosen }),
            done: `Marked ${chosen.length === 1 ? '1 vulnerability' : `${chosen.length} vulnerabilities`} as not affecting you.`,
            undo: true,
            partial: chosen.length < single.findings.length,
          })
        : decide({
            issues,
            save: () => api.decide(targets(issues), { action: 'ignore', reason, scope, ...(days ? { days } : {}) }),
            done: `Ignored ${what}${until}.${scope === 'issue' ? '' : ' What future scans find there is ignored too.'}`,
            undo: true,
          }));
      onClose();
      onDone?.();
    } catch (e) {
      setSaving(false);
      setError((e as Error).message);
    }
  };

  return (
    <Dialog title={many ? `Ignore ${issues.length} issues` : 'Ignore issue'} onClose={onClose}>
      <form className="decision" onSubmit={submit}>
        {single && <p>{inline(single.title)}</p>}
        {single?.kind === 'dependency' && single.asset.type === 'repository' && (
          <label className="field">
            <span>Kind of reason</span>
            <select value={justification} onChange={(e) => setJustification(e.target.value as Justification | '')}>
              <option value="">We accept the risk, or another reason</option>
              <optgroup label="It doesn’t affect us, because">
                {Object.entries(JUSTIFICATION_LABEL).map(([id, label]) => (
                  <option key={id} value={id}>
                    {label[0].toUpperCase() + label.slice(1)}
                  </option>
                ))}
              </optgroup>
            </select>
          </label>
        )}
        {single && justification && single.findings.length > 1 && (
          <fieldset className="options compact">
            <legend>Which ones don’t affect you?</legend>
            {single.findings.map((f) => (
              <label key={f.id}>
                <input type="checkbox" checked={!affecting.includes(f.id)} onChange={(e) => setAffecting(e.target.checked ? affecting.filter((id) => id !== f.id) : [...affecting, f.id])} />
                <span>
                  {f.ruleId} <span className="hint">{inline(f.title)}</span>
                </span>
              </label>
            ))}
          </fieldset>
        )}
        <label className="field">
          <span>{justification ? 'How do you know? This goes in the VEX.' : many ? 'Why ignore them?' : 'Why ignore it?'}</span>
          <textarea
            autoFocus
            rows={3}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && (e.metaKey || e.ctrlKey) && e.currentTarget.form?.requestSubmit()}
            required
            minLength={3}
            maxLength={500}
          />
        </label>
        {!justification && reaches.length > 1 && (
          <fieldset className="options compact">
            <legend>What to ignore</legend>
            {reaches.map((reach) => (
              <label key={reach.scope}>
                <input type="radio" name="scope" checked={scope === reach.scope} onChange={() => setScope(reach.scope)} />
                <span>
                  {reach.label}
                  {reach.hides.map((line) => (
                    <span key={line} className="hint">
                      {line}
                    </span>
                  ))}
                </span>
              </label>
            ))}
          </fieldset>
        )}
        {!justification && (
          <label className="field">
            <span>For how long</span>
            <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
              {PERIODS.map(([d, label]) => (
                <option key={d} value={d}>
                  {label}
                </option>
              ))}
            </select>
          </label>
        )}
        {error && <p className="notice bad">{error}</p>}
        <div className="dialog-actions">
          <button type="button" className="ghost" onClick={onClose}>
            Cancel
          </button>
          <button className="primary" disabled={saving || (!!justification && chosen.length === 0)}>
            {saving ? 'Saving…' : justification ? 'Mark not affected' : many ? `Ignore ${issues.length} issues` : 'Ignore'}
          </button>
        </div>
      </form>
    </Dialog>
  );
}
