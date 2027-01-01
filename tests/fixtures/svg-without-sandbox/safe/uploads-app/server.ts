import express from 'express';
import path from 'node:path';
import { upload } from './upload';
import { requireUser } from './auth';

const app = express();

app.post('/api/images', requireUser, upload.single('image'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'missing file' });
  res.status(201).json({ url: `/uploads/${req.file.filename}` });
});

app.use(
  '/uploads',
  express.static(path.join(process.cwd(), 'public-uploads'), {
    setHeaders: (res) => {
      res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
      res.setHeader('X-Content-Type-Options', 'nosniff');
    },
  }),
);

app.listen(3000);
