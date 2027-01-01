import { z } from 'zod';

function noControlChars(value: string): boolean {
  return !/[\p{Cc}\p{Cf}\u2028\u2029]/u.test(value);
}

const nicknameField = z.string().trim().min(2).max(30).refine(noControlChars, 'Unsupported characters');

export const memberSignupSchema = z.object({
  nickname: nicknameField,
  email: z.string().email(),
});
