import { OuterheavenError } from './errors.js';

export interface SchedulerConfig {
  maxGlobalConcurrency: number;
  maxPerTargetConcurrency: number;
}

interface Waiter {
  targetKey: string;
  resolve: () => void;
  reject: (err: Error) => void;
  signal?: AbortSignal;
  onAbort?: () => void;
}

export class BoundedRunScheduler {
  private readonly maxGlobal: number;
  private readonly maxPerTarget: number;
  private activeGlobal = 0;
  private readonly activeByTarget = new Map<string, number>();
  private readonly queue: Waiter[] = [];
  private readonly runControllers = new Map<string, AbortController>();

  constructor(config?: Partial<SchedulerConfig>) {
    this.maxGlobal = Math.max(1, config?.maxGlobalConcurrency ?? 4);
    this.maxPerTarget = Math.max(1, config?.maxPerTargetConcurrency ?? 2);
  }

  registerRun(runId: string): AbortController {
    const existing = this.runControllers.get(runId);
    if (existing) return existing;
    const ctrl = new AbortController();
    this.runControllers.set(runId, ctrl);
    return ctrl;
  }

  cancelRun(runId: string): boolean {
    const ctrl = this.runControllers.get(runId);
    if (!ctrl) return false;
    ctrl.abort(new OuterheavenError('RUN_CANCELLED', `Run "${runId}" was cancelled.`));
    return true;
  }

  unregisterRun(runId: string): void {
    this.runControllers.delete(runId);
  }

  isCancelled(runId: string): boolean {
    return this.runControllers.get(runId)?.signal.aborted ?? false;
  }

  getStats(): {
    activeGlobal: number;
    maxGlobal: number;
    maxPerTarget: number;
    activeByTarget: Record<string, number>;
    queued: number;
  } {
    return {
      activeGlobal: this.activeGlobal,
      maxGlobal: this.maxGlobal,
      maxPerTarget: this.maxPerTarget,
      activeByTarget: Object.fromEntries(this.activeByTarget.entries()),
      queued: this.queue.length,
    };
  }

  async schedule<T>(
    targetKey: string,
    fn: () => Promise<T>,
    signal?: AbortSignal
  ): Promise<T> {
    if (signal?.aborted) {
      throw new OuterheavenError('RUN_CANCELLED', 'Task cancelled before scheduling.');
    }

    await this.acquire(targetKey, signal);
    try {
      if (signal?.aborted) {
        throw new OuterheavenError('RUN_CANCELLED', 'Task cancelled while awaiting concurrency slot.');
      }
      return await fn();
    } finally {
      this.release(targetKey);
    }
  }

  private canAcquire(targetKey: string): boolean {
    if (this.activeGlobal >= this.maxGlobal) return false;
    const targetActive = this.activeByTarget.get(targetKey) ?? 0;
    return targetActive < this.maxPerTarget;
  }

  private acquire(targetKey: string, signal?: AbortSignal): Promise<void> {
    if (this.canAcquire(targetKey)) {
      this.activeGlobal += 1;
      this.activeByTarget.set(targetKey, (this.activeByTarget.get(targetKey) ?? 0) + 1);
      return Promise.resolve();
    }

    return new Promise<void>((resolve, reject) => {
      const waiter: Waiter = { targetKey, resolve, reject, signal };
      if (signal) {
        const onAbort = () => {
          const idx = this.queue.indexOf(waiter);
          if (idx !== -1) this.queue.splice(idx, 1);
          reject(new OuterheavenError('RUN_CANCELLED', 'Task cancelled in scheduler queue.'));
        };
        waiter.onAbort = onAbort;
        signal.addEventListener('abort', onAbort, { once: true });
      }
      this.queue.push(waiter);
    });
  }

  private release(targetKey: string): void {
    this.activeGlobal = Math.max(0, this.activeGlobal - 1);
    const cur = (this.activeByTarget.get(targetKey) ?? 1) - 1;
    if (cur <= 0) this.activeByTarget.delete(targetKey);
    else this.activeByTarget.set(targetKey, cur);

    for (let i = 0; i < this.queue.length; i += 1) {
      const candidate = this.queue[i];
      if (this.canAcquire(candidate.targetKey)) {
        this.queue.splice(i, 1);
        if (candidate.signal && candidate.onAbort) {
          candidate.signal.removeEventListener('abort', candidate.onAbort);
        }
        this.activeGlobal += 1;
        this.activeByTarget.set(
          candidate.targetKey,
          (this.activeByTarget.get(candidate.targetKey) ?? 0) + 1
        );
        candidate.resolve();
        break;
      }
    }
  }
}
