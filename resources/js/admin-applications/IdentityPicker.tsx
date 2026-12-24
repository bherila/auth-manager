import { Search } from 'lucide-react';
import { KeyboardEvent, useEffect, useId, useMemo, useState } from 'react';

import type { AccessGroup, DirectoryResponse } from '@/admin-directory/types';
import { Input } from '@/components/ui/input';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';
import { t } from '@/lib/i18n';

import { PrincipalIcon } from './PrincipalIcon';
import type { Principal } from './types';
import { BUILT_IN_LABELS, principalKey, principalName } from './types';

type Scope = 'all' | 'people' | 'groups';

interface IdentityPickerProps {
  groups: AccessGroup[];
  /** Built-in principals offered by name; none when the caller handles them elsewhere. */
  builtIns?: ('everyone' | 'all_users' | 'administrators')[];
  /** Already listed: shown but not chosen again. */
  exclude?: string[];
  /** Shown but not chosen, each with the reason, by principal key. */
  unavailable?: Record<string, string>;
  label: string;
  onPick: (principal: Principal) => void;
  autoFocus?: boolean;
}

const BUILT_IN_HINTS: Record<string, string> = {
  everyone: t('Every account, and people without one'),
  all_users: t('Every account except test logins'),
  administrators: t('Provider administrators'),
};

/**
 * One box that finds people and groups together, each result marked with what it is: the
 * identity picker of a file-permissions dialog. Built-in principals match by name too.
 */
export function IdentityPicker({ groups, builtIns = [], exclude = [], unavailable = {}, label, onPick, autoFocus = false }: IdentityPickerProps) {
  const id = useId();
  const [text, setText] = useState('');
  const [scope, setScope] = useState<Scope>('all');
  const [people, setPeople] = useState<Principal[]>([]);
  const [searching, setSearching] = useState(false);
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);

  useEffect(() => {
    const search = text.trim();
    if (scope === 'groups' || search.length < 2) {
      setPeople([]);
      setSearching(false);
      return undefined;
    }
    let current = true;
    setSearching(true);
    const timer = window.setTimeout(() => {
      const params = new URLSearchParams({ search, per_page: '6' });
      void fetchWrapper.get(appPath(`/api/admin/users?${params.toString()}`))
        .then((response) => {
          if (current) setPeople((response as DirectoryResponse).users.map((user) => ({ kind: 'person', id: user.id, name: user.name, email: user.email })));
        })
        .catch(() => { if (current) setPeople([]); })
        .finally(() => { if (current) setSearching(false); });
    }, 250);

    return () => { current = false; window.clearTimeout(timer); };
  }, [text, scope]);

  const results = useMemo((): Principal[] => {
    const search = text.trim().toLowerCase();
    const matches = (name: string): boolean => search === '' || name.toLowerCase().includes(search);
    const builtIn: Principal[] = scope === 'all'
      ? builtIns.filter((kind) => matches(BUILT_IN_LABELS[kind])).map((kind) => ({ kind }))
      : [];
    const groupResults: Principal[] = scope === 'people' ? [] : groups
      .filter((group) => matches(group.name))
      .slice(0, 8)
      .map((group) => ({ kind: 'group', id: group.id, name: group.name }));

    return [...builtIn, ...groupResults, ...people];
  }, [text, scope, builtIns, groups, people]);

  useEffect(() => setActive(0), [text, scope]);

  function pick(principal: Principal): void {
    const key = principalKey(principal);
    if (exclude.includes(key) || unavailable[key] !== undefined) return;
    onPick(principal);
    setText('');
    setOpen(false);
  }

  function onKey(event: KeyboardEvent<HTMLInputElement>): void {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      setOpen(true);
      const step = event.key === 'ArrowDown' ? 1 : -1;
      setActive((current) => results.length === 0 ? 0 : (current + step + results.length) % results.length);
    } else if (event.key === 'Enter' && open && results[active] !== undefined) {
      event.preventDefault();
      pick(results[active]);
    } else if (event.key === 'Escape' && open) {
      event.preventDefault();
      setOpen(false);
    }
  }

  const listId = `${id}-results`;

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label htmlFor={`${id}-input`} className="text-sm font-medium">{label}</label>
        <div role="group" aria-label={t('Find')} className="bg-muted flex rounded-md p-0.5 text-xs">
          {(['all', 'people', 'groups'] as Scope[]).map((value) => (
            <button key={value} type="button" aria-pressed={scope === value} onClick={() => setScope(value)}
              className={`rounded px-2 py-1 font-medium ${scope === value ? 'bg-background shadow-sm' : 'text-muted-foreground hover:text-foreground'}`}>
              {value === 'all' ? t('People and groups') : value === 'people' ? t('People') : t('Groups')}
            </button>
          ))}
        </div>
      </div>
      <div className="relative">
        <Search className="text-muted-foreground pointer-events-none absolute top-2.5 start-2.5 size-4" aria-hidden="true" />
        <Input id={`${id}-input`} className="ps-8" role="combobox" aria-expanded={open} aria-controls={listId} aria-autocomplete="list"
          aria-activedescendant={open && results[active] !== undefined ? `${id}-option-${active}` : undefined}
          autoComplete="off" autoFocus={autoFocus} value={text}
          placeholder={scope === 'groups' ? t('Group name') : scope === 'people' ? t('Name or email') : t('Name, email or group')}
          onChange={(event) => { setText(event.target.value); setOpen(true); }}
          onFocus={() => setOpen(true)}
          onBlur={() => window.setTimeout(() => setOpen(false), 150)}
          onKeyDown={onKey} />
        {open ? (
          <ul id={listId} role="listbox" aria-label={label}
            className="bg-popover border-border absolute top-full inset-x-0 z-30 mt-1 max-h-80 overflow-y-auto rounded-md border p-1 shadow-lg">
            {results.map((principal, index) => {
              const reason = exclude.includes(principalKey(principal)) ? t('already listed') : unavailable[principalKey(principal)];
              const taken = reason !== undefined;

              return (
                <li key={principalKey(principal)} id={`${id}-option-${index}`} role="option" aria-selected={index === active} aria-disabled={taken}
                  className={`flex cursor-pointer items-center gap-2 rounded px-2 py-1.5 text-sm aria-selected:bg-accent ${taken ? 'opacity-50' : ''}`}
                  onMouseDown={(event) => event.preventDefault()} onMouseEnter={() => setActive(index)} onClick={() => pick(principal)}>
                  <PrincipalIcon principal={principal} />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium">{principalName(principal)}</span>
                    <span className="text-muted-foreground block truncate text-xs">
                      {principal.kind === 'person' ? principal.email : principal.kind === 'group' ? t('Group') : BUILT_IN_HINTS[principal.kind]}
                      {taken ? ` · ${reason}` : ''}
                    </span>
                  </span>
                </li>
              );
            })}
            {results.length === 0 ? (
              <li role="option" aria-selected={false} aria-disabled="true" className="text-muted-foreground px-2 py-2 text-sm">
                {searching ? t('Searching…') : scope !== 'groups' && text.trim().length < 2 ? t('Type two letters to find people.') : t('Nothing matches.')}
              </li>
            ) : null}
          </ul>
        ) : null}
      </div>
    </div>
  );
}
