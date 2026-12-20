import { Globe, ShieldCheck, UserRound, Users, UsersRound } from 'lucide-react';

import type { Principal } from './types';

/** One glyph per kind of principal, as in a Windows security dialog: a person, a group, or a built-in. */
export function PrincipalIcon({ principal, className = '' }: { principal: Principal; className?: string }) {
  // Keep the absolutely positioned screen-reader label inside the scrolling row.
  const base = `relative flex size-7 shrink-0 items-center justify-center rounded-md ${className}`;
  switch (principal.kind) {
    case 'person':
      return <span className={`${base} bg-sky-100 text-sky-700 dark:bg-sky-950 dark:text-sky-300`} title="Person"><UserRound className="size-4" aria-hidden="true" /><span className="sr-only">Person</span></span>;
    case 'group':
      return <span className={`${base} bg-violet-100 text-violet-700 dark:bg-violet-950 dark:text-violet-300`} title="Group"><Users className="size-4" aria-hidden="true" /><span className="sr-only">Group</span></span>;
    case 'administrators':
      return <span className={`${base} bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300`} title="Built-in"><ShieldCheck className="size-4" aria-hidden="true" /><span className="sr-only">Built-in</span></span>;
    case 'all_users':
      return <span className={`${base} bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300`} title="Built-in"><UsersRound className="size-4" aria-hidden="true" /><span className="sr-only">Built-in</span></span>;
    default:
      return <span className={`${base} bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300`} title="Built-in"><Globe className="size-4" aria-hidden="true" /><span className="sr-only">Built-in</span></span>;
  }
}
