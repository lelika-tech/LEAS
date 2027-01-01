import { z } from 'zod';

export const displayNameSchema = z.string().trim().min(2).max(40);

export const emailSchema = z.string().email();
