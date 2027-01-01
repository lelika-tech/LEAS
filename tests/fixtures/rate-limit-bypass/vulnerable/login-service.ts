
import bcrypt from 'bcryptjs';
import type { UserRepository } from './user-repository';

export class LoginService {
  private readonly failures = new Map<string, number>();
  private readonly maxFailures = 5;

  constructor(private readonly users: UserRepository) {}

  async login(email: string, password: string) {
    const key = email.trim().toLowerCase();
    if ((this.failures.get(key) ?? 0) >= this.maxFailures) {
      return { ok: false as const, status: 429, error: 'Too many attempts' };
    }

    const user = await this.users.findByEmail(key);
    const valid = user ? await bcrypt.compare(password, user.passwordHash) : false;
    if (!user || !valid) {
      return { ok: false as const, status: 401, error: 'Invalid email or password' };
    }

    this.failures.delete(key);
    return { ok: true as const, userId: user.id };
  }
}
