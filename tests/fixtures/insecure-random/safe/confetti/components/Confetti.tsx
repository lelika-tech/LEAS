'use client';
import { useMemo } from 'react';

const COLORS = ['#f94144', '#f3722c', '#f9c74f', '#90be6d', '#577590'];

export function Confetti({ pieces = 40 }: { pieces?: number }) {
  const particles = useMemo(
    () =>
      Array.from({ length: pieces }, (_, i) => ({
        key: i,
        left: `${Math.random() * 100}%`,
        delay: `${Math.random() * 2}s`,
        color: COLORS[Math.floor(Math.random() * COLORS.length)],
      })),
    [pieces],
  );

  return (
    <div className="confetti" aria-hidden="true">
      {particles.map((p) => (
        <span key={p.key} style={{ left: p.left, animationDelay: p.delay, background: p.color }} />
      ))}
    </div>
  );
}
