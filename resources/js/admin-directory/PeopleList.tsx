import { useId } from 'react';

import { PickPanel, PickRow, SearchField } from '@/components/pick-list';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { t } from '@/lib/i18n';

import type { DirectoryQuery, DirectoryStatus, Pagination } from './query';
import { rangeLabel } from './query';
import { StatusPill } from './StatusPill';
import type { AccessGroup, DirectoryUser } from './types';

interface PeopleListProps {
  query: DirectoryQuery;
  searchText: string;
  onSearchText: (value: string) => void;
  onQuery: (next: Partial<DirectoryQuery>) => void;
  people: DirectoryUser[];
  pagination: Pagination;
  loading: boolean;
  groups: AccessGroup[];
  selectedSubject: string | null;
  onSelect: (user: DirectoryUser) => void;
}

const STATUS_LABELS: Record<DirectoryStatus, string> = {
  '': t('All people'),
  active: t('Active'),
  disabled: t('Inactive'),
  administrators: t('Provider administrators'),
};

/** The master list: search, filter and one compact row per person, a page at a time. */
export function PeopleList({
  query, searchText, onSearchText, onQuery, people, pagination, loading, groups, selectedSubject, onSelect,
}: PeopleListProps) {
  const id = useId();
  const selectClass = 'border-input bg-background h-9 w-full rounded-md border px-2 text-sm';

  return (
    <PickPanel>
      <SearchField type="search" aria-label={t('Search people')} placeholder={t('Name, email or subject')} value={searchText} maxLength={255}
        autoComplete="off" onChange={(event) => onSearchText(event.target.value)} data-test="admin-directory-search" />
      <div className="grid grid-cols-2 gap-2">
        <div className="space-y-1">
          <Label htmlFor={`${id}-status`}>{t('Status')}</Label>
          <select id={`${id}-status`} className={selectClass} value={query.status}
            onChange={(event) => onQuery({ status: event.target.value as DirectoryStatus, page: 1 })}>
            {(Object.keys(STATUS_LABELS) as DirectoryStatus[]).map((status) => (
              <option key={status} value={status}>{STATUS_LABELS[status]}</option>
            ))}
          </select>
        </div>
        <div className="space-y-1">
          <Label htmlFor={`${id}-group`}>{t('Group')}</Label>
          <select id={`${id}-group`} className={selectClass} value={query.group === null ? '' : String(query.group)}
            onChange={(event) => onQuery({ group: event.target.value === '' ? null : Number(event.target.value), page: 1 })}>
            <option value="">{t('Any group')}</option>
            {groups.map((group) => <option key={group.id} value={String(group.id)}>{group.name}</option>)}
          </select>
        </div>
      </div>

      <p className="text-muted-foreground text-xs" role="status" aria-live="polite" data-test="admin-directory-count">
        {loading ? t('Loading people…') : rangeLabel(pagination, people.length)}
      </p>

      <ul role="list" hidden={!loading && people.length === 0} className="-mx-1 max-h-[70vh] space-y-0.5 overflow-y-auto" aria-busy={loading}
        aria-label={t('People')} data-test="admin-directory-people">
        {loading && people.length === 0
          ? Array.from({ length: 6 }, (_, index) => (
            <li key={index} aria-hidden="true" className="space-y-1 px-2 py-2">
              <div className="bg-muted h-4 w-2/3 animate-pulse rounded" />
              <div className="bg-muted h-3 w-1/2 animate-pulse rounded" />
            </li>
          ))
          : people.map((person) => (
            <li key={person.id}>
              <PickRow id={`person-${person.id}`} onClick={() => onSelect(person)} selected={person.subject === selectedSubject} data-test="admin-directory-person">
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm font-medium">{person.name}</span>
                  <span className="text-muted-foreground block truncate text-xs">{person.email}{person.email_verified ? '' : ` · ${t('Not confirmed')}`}</span>
                </span>
                <StatusPill user={person} />
              </PickRow>
            </li>
          ))}
      </ul>

      <nav aria-label={t('People pages')} className="flex items-center justify-between gap-2">
        <Button type="button" variant="outline" size="sm" disabled={loading || pagination.page <= 1}
          onClick={() => onQuery({ page: pagination.page - 1 })}>
          {t('Previous')}
        </Button>
        <span className="text-muted-foreground text-xs">{t('Page :page of :last', { page: pagination.page, last: Math.max(pagination.last_page, 1) })}</span>
        <Button type="button" variant="outline" size="sm" disabled={loading || pagination.page >= pagination.last_page}
          onClick={() => onQuery({ page: pagination.page + 1 })}>
          {t('Next')}
        </Button>
      </nav>
    </PickPanel>
  );
}
