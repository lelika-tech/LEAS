import { z } from 'zod';
import { displayNameSchema, emailSchema } from './fields';

export const accountUpdateSchema = z.object({
  displayName: displayNameSchema,
  email: emailSchema.optional(),
});
