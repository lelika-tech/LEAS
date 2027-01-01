import { z } from 'zod';

export const ALLOWED_LOGO_TYPES = ['image/png', 'image/jpeg', 'image/svg+xml'] as const;

export const brandingSchema = z.object({
  companyId: z.string().uuid(),
  logo: z
    .object({
      mimeType: z.enum(ALLOWED_LOGO_TYPES),
      url: z.string().url(),
    })
    .optional(),
  accent: z.string().regex(/^#[0-9a-f]{6}$/i),
});

export type Branding = z.infer<typeof brandingSchema>;
