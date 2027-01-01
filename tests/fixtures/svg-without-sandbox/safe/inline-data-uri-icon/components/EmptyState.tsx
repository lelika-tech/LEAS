const emptyIcon = `data:image/svg+xml;utf8,${encodeURIComponent(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#ddd"/></svg>',
)}`;

export function EmptyState({ title, file }: { title: string; file?: { name: string } }) {
  const headers = { 'Content-Type': 'image/svg+xml' };
  return (
    <div className="empty" data-kind={headers['Content-Type']}>
      <img src={emptyIcon} alt="" width={48} height={48} />
      <p>{file ? file.name : title}</p>
    </div>
  );
}
