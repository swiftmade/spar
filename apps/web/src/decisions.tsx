import { createContext, type ReactNode, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { api, type Issue } from './api';

export const ref = (i: Issue) => `${i.asset.id}:${i.key}`;
export const targets = (issues: Issue[]) => issues.map((i) => ({ assetId: i.asset.id, key: i.key }));

const LEAVE_MS = 450;
const calm = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

interface Decision {
  issues: Issue[];
  save: () => Promise<unknown>;
  /** What happened, in the past tense. */
  done: string;
  /** Can be taken back. true: what this decision changed opens again. */
  undo?: boolean | (() => Promise<unknown>);
  /** Some of the issue stays where it is, so its row does too. */
  partial?: boolean;
}
interface Message {
  id: number;
  text: string;
  bad?: boolean;
  undo?: () => void;
}
interface Decisions {
  /** Saves it, says so, and lets the rows leave before the lists refresh. Rejects when it could not be saved. */
  decide: (d: Decision) => Promise<void>;
  /** For a button with nowhere of its own to show an error. */
  attempt: (d: Decision) => Promise<boolean>;
  busy: ReadonlySet<string>;
  leaving: ReadonlySet<string>;
}

const Context = createContext<Decisions | null>(null);
export const useDecisions = () => useContext(Context)!;

const plus = (set: ReadonlySet<string>, refs: string[]) => new Set([...set, ...refs]);
const minus = (set: ReadonlySet<string>, refs: string[]) => new Set([...set].filter((r) => !refs.includes(r)));

/** Deciding about issues, from any list. Lives above the pages, so the message and Undo outlast the row. */
export function DecisionsProvider({ children }: { children: ReactNode }) {
  const client = useQueryClient();
  const [busy, setBusy] = useState<ReadonlySet<string>>(new Set());
  const [leaving, setLeaving] = useState<ReadonlySet<string>>(new Set());
  const [message, setMessage] = useState<Message | null>(null);
  const nextId = useRef(0);
  const say = useCallback((m: Omit<Message, 'id'>) => setMessage({ ...m, id: ++nextId.current }), []);
  const dismiss = useCallback(() => setMessage(null), []);
  const refresh = useCallback(() => Promise.all([client.invalidateQueries({ queryKey: ['projects'] }), client.invalidateQueries({ queryKey: ['assets'] })]), [client]);

  const decide = useCallback(
    async ({ issues, save, done, undo, partial }: Decision) => {
      const refs = issues.map(ref);
      setBusy((s) => plus(s, refs));
      try {
        await save();
      } catch (e) {
        setBusy((s) => minus(s, refs));
        throw e;
      }
      const takeBack = async () => {
        dismiss();
        try {
          if (typeof undo === 'function') await undo();
          else await api.decide(targets(issues), { action: 'reopen', findings: issues.flatMap((i) => i.findings.map((f) => f.id)) });
          say({ text: typeof undo === 'function' ? 'Undone.' : issues.length === 1 ? 'Undone. The issue is open again.' : `Undone. ${issues.length} issues are open again.` });
          await refresh();
        } catch (e) {
          say({ text: `Could not undo: ${(e as Error).message}`, bad: true });
        }
      };
      say({ text: done, ...(undo ? { undo: () => void takeBack() } : {}) });
      const leave = async () => {
        if (!partial) {
          setLeaving((s) => plus(s, refs));
          if (!calm()) await new Promise((r) => setTimeout(r, LEAVE_MS));
        }
        await refresh();
        setLeaving((s) => minus(s, refs));
        setBusy((s) => minus(s, refs));
      };
      void leave();
    },
    [dismiss, refresh, say],
  );
  const attempt = useCallback(
    (d: Decision) =>
      decide(d).then(
        () => true,
        (e: Error) => (say({ text: `That was not saved: ${e.message}`, bad: true }), false),
      ),
    [decide, say],
  );
  const value = useMemo(() => ({ decide, attempt, busy, leaving }), [decide, attempt, busy, leaving]);

  return (
    <Context.Provider value={value}>
      {children}
      <div className="toasts" role="status">
        {message && <Toast key={message.id} message={message} onClose={dismiss} />}
      </div>
    </Context.Provider>
  );
}

/** Stays while the pointer or the keyboard is on it, so Undo does not vanish on the way there. */
function Toast({ message, onClose }: { message: Message; onClose: () => void }) {
  const [held, setHeld] = useState(false);
  useEffect(() => {
    if (held || message.bad) return;
    const timer = setTimeout(onClose, message.undo ? 10_000 : 5_000);
    return () => clearTimeout(timer);
  }, [held, message, onClose]);
  return (
    <div className={message.bad ? 'toast bad' : 'toast'} onMouseEnter={() => setHeld(true)} onMouseLeave={() => setHeld(false)} onFocus={() => setHeld(true)} onBlur={() => setHeld(false)}>
      <span>{message.text}</span>
      {message.undo && (
        <button className="secondary small" onClick={message.undo}>
          Undo
        </button>
      )}
      <button className="icon-button" aria-label="Dismiss" onClick={onClose}>
        ×
      </button>
    </div>
  );
}

/** For a row: fades it and closes the gap once `leaves`. */
export function useLeaving(leaves: boolean) {
  const row = useRef<HTMLLIElement>(null);
  useLayoutEffect(() => {
    const el = row.current;
    if (!leaves || !el || calm()) return;
    const height = `${el.offsetHeight}px`;
    el.style.overflow = 'hidden';
    const animation = el.animate(
      [
        { height, opacity: 1 },
        { height, opacity: 0, offset: 0.5 },
        { height: '0px', opacity: 0 },
      ],
      { duration: LEAVE_MS, easing: 'ease-out', fill: 'forwards' },
    );
    return () => {
      animation.cancel();
      el.style.overflow = '';
    };
  }, [leaves]);
  return row;
}
