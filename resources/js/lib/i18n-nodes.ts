import { createElement, Fragment, type ReactNode } from 'react';

import { t } from '@/lib/i18n';

/**
 * A translated sentence with elements inside it: `tx('Sign in as :name', { name: <strong>…</strong> })`.
 * Each language puts them where its own word order needs them.
 */
export function tx(key: string, values: Record<string, ReactNode>): ReactNode {
  return t(key).split(/(:[a-z][a-z_]*)/).map((part, index) => {
    const name = part.slice(1);

    return createElement(Fragment, { key: index }, part.startsWith(':') && Object.hasOwn(values, name) ? values[name] : part);
  });
}
