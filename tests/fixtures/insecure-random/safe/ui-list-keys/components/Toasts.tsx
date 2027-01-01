'use client';
import { useCallback, useState } from 'react';

type Toast = { toastKey: string; message: string };

export function useToasts() {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const push = useCallback((message: string) => {
    const toastKey = Math.random().toString(36).slice(2);
    setToasts((current) => [...current, { toastKey, message }]);
    setTimeout(() => setToasts((current) => current.filter((t) => t.toastKey !== toastKey)), 4000);
  }, []);
  return { toasts, push };
}

export function Toasts({ toasts }: { toasts: Toast[] }) {
  return (
    <ul className="toasts">
      {toasts.map((t) => (
        <li key={t.toastKey}>{t.message}</li>
      ))}
    </ul>
  );
}
