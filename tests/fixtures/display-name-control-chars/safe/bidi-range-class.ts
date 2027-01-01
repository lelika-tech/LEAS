const BIDI_CONTROLS = /[\u202A-\u202E\u2066-\u2069\u200E\u200F]/;
const OTHER_CONTROLS = /\p{C}/u;
const NICKNAME_PATTERN = /^\S{3,20}$/u;

export class NicknameValidator {
  validate(raw: string): { ok: true; value: string } | { ok: false; reason: string } {
    const value = raw.normalize('NFC');
    if (BIDI_CONTROLS.test(value) || OTHER_CONTROLS.test(value)) {
      return { ok: false, reason: 'Nickname contains unsupported characters' };
    }
    if (!NICKNAME_PATTERN.test(value)) {
      return { ok: false, reason: 'Nickname must be 3-20 characters without spaces' };
    }
    return { ok: true, value };
  }
}
