import { SecuritySnapshot } from './types.ts';

export class RollingMemoryBuffer {
  private snapshots: SecuritySnapshot[] = [];

  constructor(private readonly maxSnapshots = 360) {}

  push(snapshot: SecuritySnapshot) {
    this.snapshots.push(snapshot);
    const evicted = this.snapshots.length > this.maxSnapshots ? this.snapshots.shift() : undefined;
    return evicted;
  }

  list() {
    return [...this.snapshots];
  }

  size() {
    return this.snapshots.length;
  }

  capacity() {
    return this.maxSnapshots;
  }
}
