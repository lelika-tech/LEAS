import multer from 'multer';
import path from 'node:path';
import { randomUUID } from 'node:crypto';

const ALLOWED = new Map([
  ['image/png', '.png'],
  ['image/jpeg', '.jpg'],
  ['image/webp', '.webp'],
]);

const storage = multer.diskStorage({
  destination: path.join(process.cwd(), 'public-uploads'),
  filename: (_req, file, cb) => cb(null, `${randomUUID()}${ALLOWED.get(file.mimetype)}`),
});

export const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => cb(null, ALLOWED.has(file.mimetype)),
});
