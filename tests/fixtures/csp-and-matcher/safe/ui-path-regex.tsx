'use client';

import { usePathname } from 'next/navigation';
import { useState } from 'react';

export function Toolbar({ onSave }: { onSave: () => void }) {
  const pathname = usePathname();
  const [isOpen, setOpen] = useState(false);
  const showCreate = /\/create$/.test(pathname);

  return (
    <div className="toolbar">
      {showCreate ? <button onClick={onSave}>Save draft</button> : null}
      <button onClick={() => setOpen(!isOpen)}>Menu</button>
    </div>
  );
}
