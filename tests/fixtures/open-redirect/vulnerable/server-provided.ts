export async function changeRoute(router: { push(path: string): void }) {
  const data = await (await fetch("/api/continue")).json();
  const destination = new URL(data.path, "https://example.test").pathname;
  router.push(destination);
}
