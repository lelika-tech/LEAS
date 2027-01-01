import { z } from 'zod';

const ConfigSchema = z
  .object({
    theme: z.object({ mode: z.enum(['light', 'dark']) }).strict().optional(),
    locale: z.string().max(10).optional(),
  })
  .strict();

type Config = { theme: { mode: 'light' | 'dark' }; locale: string };

export class ConfigStore {
  private data: Config = { theme: { mode: 'light' }, locale: 'en' };

  importFromText(text: string) {
    const parsed = ConfigSchema.parse(JSON.parse(text));
    this.data = {
      theme: { ...this.data.theme, ...parsed.theme },
      locale: parsed.locale ?? this.data.locale,
    };
  }

  get snapshot(): Config {
    return structuredClone(this.data);
  }
}
