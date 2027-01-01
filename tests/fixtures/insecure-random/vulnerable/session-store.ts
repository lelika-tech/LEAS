import type { Redis } from 'ioredis';

export class SessionStore {
  constructor(private readonly redis: Redis, private readonly ttlSeconds = 3600) {}

  private newSessionId(): string {
    let id = '';
    for (let i = 0; i < 32; i++) {
      id += Math.floor(Math.random() * 16).toString(16);
    }
    return id;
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
