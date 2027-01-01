// Browser-side helper for the admin dashboard widgets; talks to the API with the signed-in user's session.
import { createClient } from './http-client';

const api = createClient({ baseUrl: '/api', credentials: 'include' });

export function loadSystemStats(session, onLoaded) {
  if (!session?.user) return onLoaded(null);
  api.get('/system/stats', async (error, response) => {
    if (error) return onLoaded(null);
    const body = await response.json();
    onLoaded({ viewer: session.user.name, ...body });
  });
}
