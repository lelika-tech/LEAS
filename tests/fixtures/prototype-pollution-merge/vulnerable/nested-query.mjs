import http from 'node:http';

const assignNested = (target, key, value) => {
  const segments = key.replace(/\]/g, '').split('[');
  let node = target;
  segments.forEach((seg, idx) => {
    if (idx === segments.length - 1) {
      node[seg] = value;
    } else {
      node[seg] = node[seg] || {};
      node = node[seg];
    }
  });
};

export const parseNested = (search) => {
  const out = {};
  for (const [k, v] of new URLSearchParams(search)) assignNested(out, k, v);
  return out;
};

http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const filters = parseNested(url.search);
  res.setHeader('Content-Type', 'application/json');
  res.end(JSON.stringify({ filters }));
}).listen(3000);
