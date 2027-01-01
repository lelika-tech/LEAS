import express from 'express';
import type { Payload } from 'payload';

export function documentsRouter(payload: Payload) {
  const router = express.Router();

  router.get('/documents/:id', async (req, res) => {
    if (!req.user) return res.sendStatus(401);
    const doc = await payload.findByID({
      collection: 'documents',
      id: req.params.id,
      overrideAccess: true,
    });
    res.json(doc);
  });

  return router;
}
