const NICKNAME_PATTERN = /^\S{3,20}$/u;

export class NicknameValidator {
  validate(raw: string): { ok: true; value: string } | { ok: false; reason: string } {
    const value = raw.normalize('NFC');
    if (!NICKNAME_PATTERN.test(value)) {
      return { ok: false, reason: 'Nickname must be 3-20 characters without spaces' };
    }
    return { ok: true, value };
  }
}
