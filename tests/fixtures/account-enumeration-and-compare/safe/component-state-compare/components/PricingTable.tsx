'use client';
import { useMemo, useState } from 'react';

type Plan = { id: string; priceCents: number; features: string[] };

const signatureOf = (plans: Plan[]) => plans.map((p) => `${p.id}:${p.priceCents}`).join('|');

export function PricingTable({ plans, initialTab }: { plans: Plan[]; initialTab: string }) {
  const [activeKey, setActiveKey] = useState(initialTab);
  const [seenSignature, setSeenSignature] = useState('');
  const pricingSignature = useMemo(() => signatureOf(plans), [plans]);
  const changed = seenSignature !== pricingSignature;

  return (
    <div>
      {changed && <p role="status">Prices were updated.</p>}
      {plans.map((plan) => (
        <button
          key={plan.id}
          aria-pressed={plan.id === activeKey}
          onClick={() => {
            setActiveKey(plan.id);
            setSeenSignature(pricingSignature);
          }}
        >
          {plan.id}
        </button>
      ))}
    </div>
  );
}
