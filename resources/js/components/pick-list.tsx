import { Search } from 'lucide-react';
import type { ComponentProps, ReactNode } from 'react';

import { Input } from '@/components/ui/input';

/** The outlined panel that holds a list to choose from: search and filters first, then `PickRows`. */
export function PickPanel({ children }: { children: ReactNode }) {
  return <div className="border-border bg-card space-y-3 rounded-xl border p-3">{children}</div>;
}

/** A search field named by its placeholder unless `aria-label` says more. */
export function SearchField({ placeholder, ...props }: Omit<ComponentProps<typeof Input>, 'className'> & { placeholder: string }) {
  return (
    <div className="relative flex-1">
      <Search className="text-muted-foreground pointer-events-none absolute top-2.5 start-2.5 size-4" aria-hidden="true" />
      <Input aria-label={placeholder} placeholder={placeholder} {...props} className="ps-8" />
    </div>
  );
}

/** One choice in a `PickPanel`. `pick-row` in app.css gives it the site color. */
export function PickRow({ selected, ...props }: Omit<ComponentProps<'button'>, 'className' | 'type' | 'aria-current'> & { selected: boolean }) {
  return (
    <button type="button" aria-current={selected ? 'true' : undefined} {...props}
      className="pick-row flex w-full items-center gap-3 rounded-lg px-2 py-2 text-start" />
  );
}
