export class ConfigStore {
  private data: Record<string, any> = { theme: { mode: 'light' }, locale: 'en' };

  private mergeInto(dst: Record<string, any>, src: Record<string, any>) {
    for (const [key, value] of Object.entries(src)) {
      if (value && typeof value === 'object' && !Array.isArray(value)) {
        dst[key] = dst[key] ?? {};
        this.mergeInto(dst[key], value);
      } else {
        dst[key] = value;
      }
    }
  }

  importFromText(text: string) {
    this.mergeInto(this.data, JSON.parse(text));
  }

  get snapshot() {
    return this.data;
  }
}
