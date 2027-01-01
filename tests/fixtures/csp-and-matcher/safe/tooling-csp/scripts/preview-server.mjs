import http from 'node:http';
import { readFile } from 'node:fs/promises';

// Local preview of the static export; never deployed.
http
  .createServer(async (req, res) => {
    const body = await readFile(new URL('../out/index.html', import.meta.url));
    res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'");
    res.end(body);
  })
  .listen(4000);
