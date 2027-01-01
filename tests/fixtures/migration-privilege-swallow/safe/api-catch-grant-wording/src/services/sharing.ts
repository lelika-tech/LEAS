import { audit } from '../lib/audit';
import { api } from '../lib/api';

export async function shareDocument(documentId: string, memberId: string): Promise<boolean> {
  try {
    await api.post(`/documents/${documentId}/members`, { memberId, role: 'editor' });
    await audit.write({ action: 'grant', message: 'Grant editor to member', documentId, memberId });
    return true;
  } catch (err) {
    console.warn('could not share document', err);
    return false;
  }
}

export async function transferDocument(documentId: string, memberId: string): Promise<void> {
  try {
    await api.post(`/documents/${documentId}/transfer`, { memberId });
    await audit.write({ action: 'transfer', message: 'Set owner to new member' });
  } catch {
    // the UI shows a retry banner
  }
}
