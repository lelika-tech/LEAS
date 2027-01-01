import { z } from 'zod';

export const profileSchema = z.object({
  displayName: z
    .string()
    .trim()
    .min(1)
    .max(32)
    .regex(/^[\p{L}\p{M}\p{N}][\p{L}\p{M}\p{N} '.-]*$/u, 'Use letters, numbers, spaces and . - \''),
  bio: z.string().max(280).optional(),
});

export type ProfileInput = z.infer<typeof profileSchema>;

export function parseProfile(input: unknown): ProfileInput {
  return profileSchema.parse(input);
}
