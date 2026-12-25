import { Download, Fingerprint, Globe, Search, UserRound, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';

import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { eventLabel } from '@/audit-events';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';
import { focusAfterRender } from '@/lib/focus';
import { formatDate, formatNumber, t, tn } from '@/lib/i18n';

interface AuditPerson {
  id: number;
  name: string | null;
  email: string | null;
  deleted: boolean;
}

interface AuditEvent {
  id: number;
  created_at: string | null;
  event: string;
  category: string | null;
  succeeded: boolean;
  suspicious: boolean;
  reason: string | null;
  auth_method: string | null;
  email: string | null;
  user: AuditPerson | null;
  actor: AuditPerson | null;
  ip_address: string | null;
  user_agent: string | null;
  /** A short digest; the session itself is never sent. */
  session: string | null;
  metadata: unknown;
}

interface AuditResponse {
  events: AuditEvent[];
  next_before: number | null;
  from: string;
  to: string;
  categories: string[];
}

interface Filters {
  q: string;
  category: string;
  outcome: string;
  from: string;
  to: string;
  subject: string;
  session_of: string;
}

const FILTER_KEYS: (keyof Filters)[] = ['q', 'category', 'outcome', 'from', 'to', 'subject', 'session_of'];

const CATEGORY_LABELS: Record<string, string> = {
  sign_in: t('Sign-in'),
  access: t('Access'),
  invitations: t('Invitations'),
  directory: t('Directory'),
  administration: t('Administration'),
  mail: t('Mail'),
};

const SEARCH_DELAY_MS = 300;

function readFilters(search: string): Filters {
  const params = new URLSearchParams(search);
  const filters = Object.fromEntries(FILTER_KEYS.map((key) => [key, params.get(key) ?? ''])) as unknown as Filters;

  return filters;
}

function queryString(filters: Filters, extra: Record<string, string> = {}): string {
  const params = new URLSearchParams();
  for (const key of FILTER_KEYS) {
    if (filters[key] !== '') params.set(key, filters[key]);
  }
  for (const [key, value] of Object.entries(extra)) params.set(key, value);
  const text = params.toString();

  return text === '' ? '' : `?${text}`;
}

function errorText(error: unknown): string {
  return typeof error === 'string' ? error : error instanceof Error ? error.message : t('The request failed.');
}

function personLabel(person: AuditPerson | null, email: string | null = null): string {
  if (person === null) return email ?? '—';
  const name = person.name ?? person.email ?? t('Account :id', { id: String(person.id) });

  return person.deleted ? t(':name (deleted)', { name }) : name;
}

function time(value: string | null): string {
  return value === null ? '—' : formatDate(value, { dateStyle: 'medium', timeStyle: 'medium' });
}

/** A date of the search, which has no time and so no time zone. */
function day(value: string): string {
  return formatDate(value + 'T00:00:00Z', { dateStyle: 'medium', timeZone: 'UTC' });
}

function Outcome({ event }: { event: AuditEvent }) {
  if (event.suspicious) {
    return <span className="rounded-full bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-800 dark:bg-amber-950 dark:text-amber-300">{t('Suspicious')}</span>;
  }

  return event.succeeded
    ? <span className="bg-success/10 text-success rounded-full px-2 py-0.5 text-xs font-medium">{t('OK')}</span>
    : <span className="bg-destructive/10 text-destructive rounded-full px-2 py-0.5 text-xs font-medium">{t('Failed')}</span>;
}

const selectClass = 'border-input bg-background h-9 rounded-md border px-2 text-sm';

function Detail({ event, onFilter, onClose }: { event: AuditEvent; onFilter: (next: Partial<Filters>) => void; onClose: () => void }) {
  const rows: [string, string | null][] = [
    [t('Time'), time(event.created_at)],
    [t('Event'), event.event],
    [t('Category'), event.category === null ? null : CATEGORY_LABELS[event.category] ?? event.category],
    [t('Reason'), event.reason],
    [t('Method'), event.auth_method],
    [t('Person'), event.user === null ? event.email : `${personLabel(event.user)}${event.user.email ? ` <${event.user.email}>` : ''}`],
    [t('Acting administrator'), event.actor === null ? null : personLabel(event.actor)],
    [t('Address typed'), event.user === null ? null : event.email],
    [t('IP address'), event.ip_address],
    [t('Browser'), event.user_agent],
    [t('Session'), event.session],
  ];

  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), [event.id]);

  return (
    <section aria-labelledby="audit-detail-heading" className="border-border bg-card space-y-4 rounded-xl border p-5">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 id="audit-detail-heading" ref={heading} tabIndex={-1} className="text-lg font-semibold outline-none">{eventLabel(event.event)}</h2>
          <p className="text-muted-foreground text-sm">{t('Event :id', { id: String(event.id) })}</p>
        </div>
        <div className="flex items-center gap-2">
          <Outcome event={event} />
          <Button type="button" variant="ghost" size="icon-sm" aria-label={t('Close')} onClick={onClose}><X /></Button>
        </div>
      </div>
      <dl className="grid gap-x-4 gap-y-2 text-sm sm:grid-cols-[10rem_minmax(0,1fr)]">
        {rows.filter(([, value]) => value !== null && value !== '').map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-muted-foreground">{label}</dt>
            <dd className="break-words">{value}</dd>
          </div>
        ))}
      </dl>
      {event.metadata !== null && event.metadata !== undefined ? (
        <div>
          <h3 className="text-muted-foreground mb-1 text-xs font-medium tracking-wide uppercase">{t('Details')}</h3>
          <pre className="bg-muted max-h-72 overflow-auto rounded-md p-3 text-xs">{JSON.stringify(event.metadata, null, 2)}</pre>
        </div>
      ) : null}
      <div className="flex flex-wrap gap-2">
        {event.user !== null ? (
          <Button type="button" variant="outline" size="sm" onClick={() => onFilter({ subject: String(event.user?.id), session_of: '', q: '' })}>
            <UserRound /> {t('Everything for this person')}
          </Button>
        ) : null}
        {event.session !== null ? (
          <Button type="button" variant="outline" size="sm" onClick={() => onFilter({ session_of: String(event.id), subject: '', q: '' })}>
            <Fingerprint /> {t('Same session')}
          </Button>
        ) : null}
        {event.ip_address !== null ? (
          <Button type="button" variant="outline" size="sm" onClick={() => onFilter({ q: event.ip_address ?? '', subject: '', session_of: '' })}>
            <Globe /> {t('Same IP address')}
          </Button>
        ) : null}
      </div>
    </section>
  );
}

function AuditLogPage({ maxDays, exportRows }: { maxDays: number; exportRows: number }) {
  const [filters, setFilters] = useState<Filters>(() => readFilters(window.location.search));
  const [searchText, setSearchText] = useState(filters.q);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [nextBefore, setNextBefore] = useState<number | null>(null);
  const [window_, setWindow] = useState<{ from: string; to: string } | null>(null);
  const [categories, setCategories] = useState<string[]>(Object.keys(CATEGORY_LABELS));
  const [selected, setSelected] = useState<AuditEvent | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const generation = useRef(0);

  const update = useCallback((next: Partial<Filters>): void => {
    setFilters((current) => ({ ...current, ...next }));
    if (next.q !== undefined) setSearchText(next.q);
  }, []);

  useEffect(() => {
    window.history.replaceState(null, '', `${window.location.pathname}${queryString(filters)}`);
  }, [filters]);

  useEffect(() => {
    if (searchText.trim() === filters.q.trim()) return undefined;
    const timer = window.setTimeout(() => update({ q: searchText.trim() }), SEARCH_DELAY_MS);

    return () => window.clearTimeout(timer);
  }, [searchText, filters.q, update]);

  const load = useCallback(async (before: number | null): Promise<void> => {
    const current = ++generation.current;
    setLoading(true);
    setError(null);
    try {
      const response = await fetchWrapper.get(appPath(`/api/admin/audit-log${queryString(filters, before === null ? {} : { before: String(before) })}`)) as AuditResponse;
      if (current !== generation.current) return;
      setEvents((existing) => before === null ? response.events : [...existing, ...response.events]);
      setNextBefore(response.next_before);
      setWindow({ from: response.from, to: response.to });
      setCategories(response.categories);
    } catch (caught) {
      if (current === generation.current) setError(errorText(caught));
    } finally {
      if (current === generation.current) setLoading(false);
    }
  }, [filters]);

  useEffect(() => {
    setSelected(null);
    void load(null);
  }, [load]);

  const exportHref = useMemo(() => appPath(`/api/admin/audit-log/export${queryString(filters)}`), [filters]);
  const narrowed = filters.subject !== '' || filters.session_of !== '';

  return (
    <main className="mx-auto max-w-7xl space-y-5 px-4 py-8">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="ui-page-title">{t('Audit log')}</h1>
          <p className="text-muted-foreground mt-1 max-w-3xl text-sm">
            {tn(maxDays, 'Sign-ins, access changes, invitations and administration, newest first. Search covers up to :count day at a time.|Sign-ins, access changes, invitations and administration, newest first. Search covers up to :count days at a time.')}
          </p>
        </div>
        <Button asChild variant="outline">
          <a href={exportHref} download><Download /> {t('Export CSV')}</a>
        </Button>
      </header>

      <form className="border-border bg-card flex flex-wrap items-end gap-3 rounded-xl border p-4" role="search" onSubmit={(event) => { event.preventDefault(); update({ q: searchText.trim() }); }}>
        <div className="min-w-56 flex-1 space-y-1">
          <Label htmlFor="audit-search">{t('Search')}</Label>
          <div className="relative">
            <Search className="text-muted-foreground pointer-events-none absolute top-2.5 start-2.5 size-4" aria-hidden="true" />
            <Input id="audit-search" className="ps-8" placeholder={t('Person, email, event, reason or IP address')} value={searchText} maxLength={200}
              onChange={(event) => setSearchText(event.target.value)} />
          </div>
        </div>
        <div className="space-y-1">
          <Label htmlFor="audit-category">{t('Category')}</Label>
          <select id="audit-category" className={selectClass} value={filters.category} onChange={(event) => update({ category: event.target.value })}>
            <option value="">{t('All')}</option>
            {categories.map((category) => <option key={category} value={category}>{CATEGORY_LABELS[category] ?? category}</option>)}
          </select>
        </div>
        <div className="space-y-1">
          <Label htmlFor="audit-outcome">{t('Outcome')}</Label>
          <select id="audit-outcome" className={selectClass} value={filters.outcome} onChange={(event) => update({ outcome: event.target.value })}>
            <option value="">{t('Any')}</option>
            <option value="failed">{t('Failed or suspicious')}</option>
            <option value="suspicious">{t('Suspicious')}</option>
          </select>
        </div>
        <div className="space-y-1">
          <Label htmlFor="audit-from">{t('From')}</Label>
          <Input id="audit-from" type="date" className="w-40" value={filters.from || window_?.from || ''} onChange={(event) => update({ from: event.target.value })} />
        </div>
        <div className="space-y-1">
          <Label htmlFor="audit-to">{t('To')}</Label>
          <Input id="audit-to" type="date" className="w-40" value={filters.to || window_?.to || ''} onChange={(event) => update({ to: event.target.value })} />
        </div>
      </form>

      {narrowed ? (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          {filters.subject !== '' ? (
            <span className="bg-accent inline-flex items-center gap-1 rounded-full px-3 py-1">
              {t('Everything for account :id', { id: filters.subject })}
              <button type="button" aria-label={t('Clear person')} onClick={() => update({ subject: '' })}><X className="size-3.5" /></button>
            </span>
          ) : null}
          {filters.session_of !== '' ? (
            <span className="bg-accent inline-flex items-center gap-1 rounded-full px-3 py-1">
              {t('The session of event :id', { id: filters.session_of })}
              <button type="button" aria-label={t('Clear session')} onClick={() => update({ session_of: '' })}><X className="size-3.5" /></button>
            </span>
          ) : null}
        </div>
      ) : null}

      <div aria-live="polite">
        {error !== null ? <p className="border-destructive bg-destructive/10 text-destructive rounded-md border p-3 text-sm" role="alert">{error}</p> : null}
      </div>

      <div className="grid grid-cols-[minmax(0,1fr)] gap-6 lg:grid-cols-[minmax(0,1fr)_28rem]">
        <div className={selected !== null ? 'hidden lg:block' : ''}>
          <div className="border-border bg-card overflow-hidden rounded-xl border">
            <table className="w-full text-sm">
              <thead className="bg-muted/50 text-muted-foreground text-xs [&_th]:text-start">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">{t('Time')}</th>
                  <th scope="col" className="px-3 py-2 font-medium">{t('Event')}</th>
                  <th scope="col" className="hidden px-3 py-2 font-medium md:table-cell">{t('Person')}</th>
                  <th scope="col" className="hidden px-3 py-2 font-medium xl:table-cell">{t('IP address')}</th>
                  <th scope="col" className="px-3 py-2 font-medium">{t('Outcome')}</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => (
                  <tr key={event.id}
                    className={`border-border hover:bg-accent/60 cursor-pointer border-t ${selected?.id === event.id ? 'bg-accent' : ''}`}
                    onClick={() => setSelected(event)}>
                    <td className="text-muted-foreground px-3 py-2 whitespace-nowrap">{time(event.created_at)}</td>
                    <td className="px-3 py-2">
                      <button type="button" id={`event-${event.id}`} aria-current={selected?.id === event.id ? 'true' : undefined} className="text-start font-medium hover:underline" onClick={(click) => { click.stopPropagation(); setSelected(event); }}>
                        {eventLabel(event.event)}
                      </button>
                      {event.actor !== null ? <span className="text-muted-foreground block text-xs">{t('By :name', { name: personLabel(event.actor) })}</span> : null}
                    </td>
                    <td className="hidden px-3 py-2 md:table-cell">{personLabel(event.user, event.email)}</td>
                    <td className="text-muted-foreground hidden px-3 py-2 font-mono text-xs xl:table-cell">{event.ip_address ?? '—'}</td>
                    <td className="px-3 py-2"><Outcome event={event} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {events.length === 0 && !loading ? (
              <p className="text-muted-foreground p-8 text-center text-sm">{t('No events match this search.')}</p>
            ) : null}
          </div>
          <div className="mt-3 flex items-center justify-between gap-3 text-sm">
            <span className="text-muted-foreground">
              {loading ? t('Loading…') : window_
                ? tn(events.length, ':count event from :from to :to|:count events from :from to :to', { from: day(window_.from), to: day(window_.to) })
                : tn(events.length, ':count event|:count events')}
            </span>
            {nextBefore !== null ? (
              <Button type="button" variant="outline" size="sm" disabled={loading} onClick={() => void load(nextBefore)}>{t('Load more')}</Button>
            ) : null}
          </div>
          <p className="text-muted-foreground mt-2 text-xs">{t('An export holds at most :count events of this search.', { count: formatNumber(exportRows) })}</p>
        </div>
        <div className={selected === null ? 'hidden lg:block' : ''}>
          {selected !== null ? (
            <div className="lg:sticky lg:top-20">
              <Detail event={selected} onClose={() => { setSelected(null); focusAfterRender(`event-${selected.id}`); }} onFilter={update} />
            </div>
          ) : (
            <p className="text-muted-foreground border-border rounded-md border border-dashed p-8 text-center text-sm">
              {t('Choose an event to see who, from where, and what changed.')}
            </p>
          )}
        </div>
      </div>
    </main>
  );
}

const mount = document.getElementById('audit-log-mount');
if (mount !== null) {
  createRoot(mount).render(<AuditLogPage maxDays={Number(mount.dataset.maxDays ?? 366)} exportRows={Number(mount.dataset.exportRows ?? 10000)} />);
}
