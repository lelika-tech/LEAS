import type { Request, Response } from 'express';
import { getDiagram } from './diagrams';

export async function downloadDiagram(req: Request, res: Response) {
  if (!req.user) return res.sendStatus(401);
  const diagram = await getDiagram(req.params.id, req.user.id);
  if (!diagram) return res.sendStatus(404);
  res.setHeader('Content-Type', 'image/svg+xml');
  res.setHeader('Content-Disposition', `attachment; filename="diagram-${diagram.id}.svg"`);
  res.setHeader('Cache-Control', 'private, no-store');
  res.send(diagram.svg);
}
