export async function fetchWithRetry(url: string, attempts = 4): Promise<Response> {
  let lastError: unknown;
  for (let attempt = 0; attempt < attempts; attempt++) {
    try {
      const res = await fetch(url);
      if (res.status < 500) return res;
      lastError = new Error(`upstream ${res.status}`);
    } catch (err) {
      lastError = err;
    }
    const base = 200 * 2 ** attempt;
    const jitter = Math.random() * base;
    await new Promise((resolve) => setTimeout(resolve, base + jitter));
  }
  throw lastError;
}
