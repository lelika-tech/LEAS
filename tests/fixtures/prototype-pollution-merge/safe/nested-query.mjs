import http from 'node:http';

const assignNested = (target, key, value) => {
  const segments = key.replace(/\]/g, '').split('[');
  let node = target;
  segments.forEach((seg, idx) => {
    if (seg === '__proto__' || seg === 'constructor' || seg === 'prototype') {
      throw new TypeError('unsupported key');
    }
    if (idx === segments.length - 1) {
      node[seg] = value;
    } else {
      node[seg] = node[seg] || Object.create(null);
      node = node[seg];
    }
  });
};

export const parseNested = (search) => {
  const out = Object.create(null);
  for (const [k, v] of new URLSearchParams(search)) assignNested(out, k, v);
  return out;
};

http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  let filters;
  try {
    filters = parseNested(url.search);
  } catch {
    res.statusCode = 400;
    return res.end();
  }
  res.setHeader('Content-Type', 'application/json');
  res.end(JSON.stringify({ filters }));
}).listen(3000);
