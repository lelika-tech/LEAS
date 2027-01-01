const STORAGE_KEY = 'analytics_session';

function analyticsSessionId() {
  let id = window.sessionStorage.getItem(STORAGE_KEY);
  if (!id) {
    id = Math.random().toString(36).slice(2) + Date.now().toString(36);
    window.sessionStorage.setItem(STORAGE_KEY, id);
  }
  return id;
}

export function track(event, props = {}) {
  navigator.sendBeacon('/collect', JSON.stringify({ event, props, session: analyticsSessionId() }));
}
