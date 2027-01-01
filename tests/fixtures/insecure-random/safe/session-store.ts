import { randomUUID } from 'node:crypto';
import type { Redis } from 'ioredis';

export class SessionStore {
  constructor(private readonly redis: Redis, private readonly ttlSeconds = 3600) {}

  private newSessionId(): string {
    return randomUUID();
  }

  async create(userId: string): Promise<string> {
    const sid = this.newSessionId();
    await this.redis.set(`sess:${sid}`, JSON.stringify({ userId }), 'EX', this.ttlSeconds);
    return sid;
  }

  async destroy(sid: string): Promise<void> {
    await this.redis.del(`sess:${sid}`);
  }
}
