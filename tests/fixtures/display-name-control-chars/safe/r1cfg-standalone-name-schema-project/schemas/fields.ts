import { z } from 'zod';

export const displayNameSchema = z
  .string()
  .trim()
  .min(2)
  .max(40)
  .regex(/^[\p{L}\p{N} .'-]+$/u, 'Letters, numbers, spaces and . \' - only');

export const emailSchema = z.string().email();
