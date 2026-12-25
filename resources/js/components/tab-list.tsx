import { KeyboardEvent, useRef } from 'react';

export interface TabItem<T extends string> {
  id: T;
  label: string;
}

interface TabListProps<T extends string> {
  /** Accessible name of the tab row. */
  label: string;
  /** Prefix for tab and panel ids: tabs are `${idPrefix}-tab-${id}`, panels `${idPrefix}-panel-${id}`. */
  idPrefix: string;
  items: TabItem<T>[];
  value: T;
  onChange: (next: T) => void;
}

export function tabIds(idPrefix: string, id: string): { tab: string; panel: string } {
  return { tab: `${idPrefix}-tab-${id}`, panel: `${idPrefix}-panel-${id}` };
}

/**
 * An underlined tab row following the WAI-ARIA tabs pattern: one tab stop, arrow keys move and
 * select, Home and End jump to the ends. It scrolls sideways instead of widening the page on a phone.
 */
export function TabList<T extends string>({ label, idPrefix, items, value, onChange }: TabListProps<T>) {
  const refs = useRef<Partial<Record<T, HTMLButtonElement | null>>>({});

  function onKey(event: KeyboardEvent<HTMLButtonElement>, index: number): void {
    const last = items.length - 1;
    const next = event.key === 'ArrowRight' ? (index + 1) % items.length
      : event.key === 'ArrowLeft' ? (index + last) % items.length
        : event.key === 'Home' ? 0
          : event.key === 'End' ? last
            : null;
    if (next === null) return;
    event.preventDefault();
    onChange(items[next].id);
    refs.current[items[next].id]?.focus();
  }

  return (
    <div role="tablist" aria-label={label} className="border-border flex gap-1 overflow-x-auto border-b">
      {items.map((item, index) => {
        const ids = tabIds(idPrefix, item.id);
        const selected = item.id === value;

        return (
          <button key={item.id} ref={(element) => { refs.current[item.id] = element; }} type="button" role="tab"
            id={ids.tab} aria-controls={ids.panel} aria-selected={selected} tabIndex={selected ? 0 : -1}
            onClick={() => onChange(item.id)} onKeyDown={(event) => onKey(event, index)}
            className={`border-b-2 px-3 py-2 text-sm font-medium whitespace-nowrap outline-none focus-visible:inset-ring-[3px] focus-visible:inset-ring-ui-tint-fg/50 ${selected ? 'border-ui-tint-fg' : 'text-muted-foreground border-transparent hover:text-foreground'}`}>
            {item.label}
          </button>
        );
      })}
    </div>
  );
}
