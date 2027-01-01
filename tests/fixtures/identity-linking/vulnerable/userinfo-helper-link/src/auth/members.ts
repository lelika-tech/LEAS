import { db } from '../db';

export async function linkOrCreateMember(address: string, githubId: string) {
  const existing = await db.members.findOne({ email: address });
  if (existing) {
    await db.members.updateOne({ _id: existing._id }, { $set: { githubId } });
    return existing;
  }
  return db.members.insertOne({ email: address, githubId });
}
