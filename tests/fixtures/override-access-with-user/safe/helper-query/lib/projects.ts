import type { Payload, TypedUser } from 'payload';

export async function listProjectsFor(payload: Payload, user: TypedUser, search: string) {
  return payload.find({
    collection: 'projects',
    where: { name: { like: search } },
    limit: 20,
    user,
    overrideAccess: false,
  });
}
