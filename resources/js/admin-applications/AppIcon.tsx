import { useState } from 'react';

import { webUrl } from '@/lib/safe-url';
import { tint } from '@/lib/tint';

import type { RegisteredApplication } from './types';

/** An application's icon, or its initial on a tint chosen from its key. */
export function AppIcon({ application, size = 'md' }: { application: Pick<RegisteredApplication, 'key' | 'name' | 'icon_url'>; size?: 'sm' | 'md' | 'lg' }) {
  const [failed, setFailed] = useState<string | null>(null);
  const box = size === 'lg' ? 'size-16 rounded-2xl text-xl' : size === 'sm' ? 'size-8 rounded-lg text-xs' : 'size-10 rounded-xl text-sm';
  const src = webUrl(application.icon_url);

  return (
    <span aria-hidden="true" className={`relative flex shrink-0 items-center justify-center overflow-hidden font-semibold shadow-sm ring-1 ring-black/5 dark:ring-white/10 ${box} ${tint(application.key)}`}>
      {application.name.charAt(0).toUpperCase()}
      {src !== undefined && src !== failed ? (
        <img src={src} alt="" referrerPolicy="no-referrer" decoding="async" onError={() => setFailed(src)}
          className="absolute inset-0 size-full bg-white object-cover dark:bg-slate-900" />
      ) : null}
    </span>
  );
}
