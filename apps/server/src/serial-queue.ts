/**
 * Runs async jobs one at a time, in order. `coalesce` joins a request to an identical job that is still
 * waiting, so a burst of triggers (webhooks, clicks, polls) does not pile up; once a job starts, the next
 * request queues a fresh run, because what it would see may have changed.
 */
export class SerialQueue {
  private tail: Promise<unknown> = Promise.resolve();
  private readonly waiting = new Map<string, Promise<unknown>>();

  run<T>(job: () => Promise<T> | T): Promise<T> {
    const result = this.tail.then(job, job);
    this.tail = result.catch(() => undefined);
    return result;
  }

  coalesce<T>(key: string, job: () => Promise<T>): Promise<T> {
    const existing = this.waiting.get(key);
    if (existing) return existing as Promise<T>;
    const result = this.run(() => {
      this.waiting.delete(key);
      return job();
    });
    this.waiting.set(key, result);
    return result;
  }

  /** Resolves once every job queued so far has finished. */
  idle(): Promise<void> {
    return this.run(() => undefined);
  }
}
