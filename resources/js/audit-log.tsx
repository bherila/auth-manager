import { Download, Fingerprint, Globe, Search, UserRound, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';

import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';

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
  sign_in: 'Sign-in',
  access: 'Access',
  invitations: 'Invitations',
  directory: 'Directory',
  administration: 'Administration',
  mail: 'Mail',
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
  return typeof error === 'string' ? error : error instanceof Error ? error.message : 'The request failed.';
}

function eventLabel(event: string): string {
  const text = event.replace(/_/g, ' ');

  return text.charAt(0).toUpperCase() + text.slice(1);
}

function personLabel(person: AuditPerson | null, email: string | null = null): string {
  if (person === null) return email ?? '—';
  const name = person.name ?? person.email ?? `Account ${person.id}`;

  return person.deleted ? `${name} (deleted)` : name;
}

function time(value: string | null): string {
  if (value === null) return '—';
  const date = new Date(value);

  return Number.isNaN(date.getTime()) ? value : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
}

function Outcome({ event }: { event: AuditEvent }) {
  if (event.suspicious) {
    return <span className="rounded-full bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-800 dark:bg-amber-950 dark:text-amber-300">Suspicious</span>;
  }

  return event.succeeded
    ? <span className="bg-success/10 text-success rounded-full px-2 py-0.5 text-xs font-medium">OK</span>
    : <span className="bg-destructive/10 text-destructive rounded-full px-2 py-0.5 text-xs font-medium">Failed</span>;
}

const selectClass = 'border-input bg-background h-9 rounded-md border px-2 text-sm';

function Detail({ event, onFilter, onClose }: { event: AuditEvent; onFilter: (next: Partial<Filters>) => void; onClose: () => void }) {
  const rows: [string, string | null][] = [
    ['Time', time(event.created_at)],
    ['Event', event.event],
    ['Category', event.category === null ? null : CATEGORY_LABELS[event.category] ?? event.category],
    ['Reason', event.reason],
    ['Method', event.auth_method],
    ['Person', event.user === null ? event.email : `${personLabel(event.user)}${event.user.email ? ` <${event.user.email}>` : ''}`],
    ['Acting administrator', event.actor === null ? null : personLabel(event.actor)],
    ['Address typed', event.user === null ? null : event.email],
    ['IP address', event.ip_address],
    ['Browser', event.user_agent],
    ['Session', event.session],
  ];

  return (
    <section aria-labelledby="audit-detail-heading" className="border-border bg-card space-y-4 rounded-xl border p-5">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 id="audit-detail-heading" className="text-lg font-semibold">{eventLabel(event.event)}</h2>
          <p className="text-muted-foreground text-sm">Event {event.id}</p>
        </div>
        <div className="flex items-center gap-2">
          <Outcome event={event} />
          <Button type="button" variant="ghost" size="icon-sm" aria-label="Close" onClick={onClose}><X /></Button>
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
          <h3 className="text-muted-foreground mb-1 text-xs font-medium tracking-wide uppercase">Details</h3>
          <pre className="bg-muted max-h-72 overflow-auto rounded-md p-3 text-xs">{JSON.stringify(event.metadata, null, 2)}</pre>
        </div>
      ) : null}
      <div className="flex flex-wrap gap-2">
        {event.user !== null ? (
          <Button type="button" variant="outline" size="sm" onClick={() => onFilter({ subject: String(event.user?.id), session_of: '', q: '' })}>
            <UserRound /> Everything for this person
          </Button>
        ) : null}
        {event.session !== null ? (
          <Button type="button" variant="outline" size="sm" onClick={() => onFilter({ session_of: String(event.id), subject: '', q: '' })}>
            <Fingerprint /> Same session
          </Button>
        ) : null}
        {event.ip_address !== null ? (
          <Button type="button" variant="outline" size="sm" onClick={() => onFilter({ q: event.ip_address ?? '', subject: '', session_of: '' })}>
            <Globe /> Same IP address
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
          <p className="text-primary text-sm font-semibold">Administration</p>
          <h1 className="text-2xl font-bold tracking-tight">Audit log</h1>
          <p className="text-muted-foreground mt-1 max-w-3xl text-sm">
            Sign-ins, access changes, invitations and administration, newest first. Search covers up to {maxDays} days at a time.
          </p>
        </div>
        <Button asChild variant="outline">
          <a href={exportHref} download><Download /> Export CSV</a>
        </Button>
      </header>

      <form className="border-border bg-card flex flex-wrap items-end gap-3 rounded-xl border p-4" role="search" onSubmit={(event) => { event.preventDefault(); update({ q: searchText.trim() }); }}>
        <div className="min-w-56 flex-1 space-y-1">
          <Label htmlFor="audit-search">Search</Label>
          <div className="relative">
            <Search className="text-muted-foreground pointer-events-none absolute top-2.5 left-2.5 size-4" aria-hidden="true" />
            <Input id="audit-search" className="pl-8" placeholder="Person, email, event, reason or IP address" value={searchText} maxLength={200}
              onChange={(event) => setSearchText(event.target.value)} />
          </div>
        </div>
        <div className="space-y-1">
          <Label htmlFor="audit-category">Category</Label>
          <select id="audit-category" className={selectClass} value={filters.category} onChange={(event) => update({ category: event.target.value })}>
            <option value="">All</option>
            {categories.map((category) => <option key={category} value={category}>{CATEGORY_LABELS[category] ?? category}</option>)}
          </select>
        </div>
        <div className="space-y-1">
          <Label htmlFor="audit-outcome">Outcome</Label>
          <select id="audit-outcome" className={selectClass} value={filters.outcome} onChange={(event) => update({ outcome: event.target.value })}>
            <option value="">Any</option>
            <option value="failed">Failed or suspicious</option>
            <option value="suspicious">Suspicious</option>
          </select>
        </div>
        <div className="space-y-1">
          <Label htmlFor="audit-from">From</Label>
          <Input id="audit-from" type="date" className="w-40" value={filters.from || window_?.from || ''} onChange={(event) => update({ from: event.target.value })} />
        </div>
        <div className="space-y-1">
          <Label htmlFor="audit-to">To</Label>
          <Input id="audit-to" type="date" className="w-40" value={filters.to || window_?.to || ''} onChange={(event) => update({ to: event.target.value })} />
        </div>
      </form>

      {narrowed ? (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="text-muted-foreground">Showing</span>
          {filters.subject !== '' ? (
            <span className="bg-accent inline-flex items-center gap-1 rounded-full px-3 py-1">
              everything for account {filters.subject}
              <button type="button" aria-label="Clear person" onClick={() => update({ subject: '' })}><X className="size-3.5" /></button>
            </span>
          ) : null}
          {filters.session_of !== '' ? (
            <span className="bg-accent inline-flex items-center gap-1 rounded-full px-3 py-1">
              the session of event {filters.session_of}
              <button type="button" aria-label="Clear session" onClick={() => update({ session_of: '' })}><X className="size-3.5" /></button>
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
              <thead className="bg-muted/50 text-muted-foreground text-left text-xs">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">Time</th>
                  <th scope="col" className="px-3 py-2 font-medium">Event</th>
                  <th scope="col" className="hidden px-3 py-2 font-medium md:table-cell">Person</th>
                  <th scope="col" className="hidden px-3 py-2 font-medium xl:table-cell">IP address</th>
                  <th scope="col" className="px-3 py-2 font-medium">Outcome</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => (
                  <tr key={event.id} aria-selected={selected?.id === event.id}
                    className="border-border hover:bg-accent/60 aria-selected:bg-accent cursor-pointer border-t"
                    onClick={() => setSelected(event)}>
                    <td className="text-muted-foreground px-3 py-2 whitespace-nowrap">{time(event.created_at)}</td>
                    <td className="px-3 py-2">
                      <button type="button" className="text-left font-medium hover:underline" onClick={(click) => { click.stopPropagation(); setSelected(event); }}>
                        {eventLabel(event.event)}
                      </button>
                      {event.actor !== null ? <span className="text-muted-foreground block text-xs">by {personLabel(event.actor)}</span> : null}
                    </td>
                    <td className="hidden px-3 py-2 md:table-cell">{personLabel(event.user, event.email)}</td>
                    <td className="text-muted-foreground hidden px-3 py-2 font-mono text-xs xl:table-cell">{event.ip_address ?? '—'}</td>
                    <td className="px-3 py-2"><Outcome event={event} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {events.length === 0 && !loading ? (
              <p className="text-muted-foreground p-8 text-center text-sm">No events match this search.</p>
            ) : null}
          </div>
          <div className="mt-3 flex items-center justify-between gap-3 text-sm">
            <span className="text-muted-foreground">
              {loading ? 'Loading…' : `${events.length} event${events.length === 1 ? '' : 's'}${window_ ? ` from ${window_.from} to ${window_.to}` : ''}`}
            </span>
            {nextBefore !== null ? (
              <Button type="button" variant="outline" size="sm" disabled={loading} onClick={() => void load(nextBefore)}>Load more</Button>
            ) : null}
          </div>
          <p className="text-muted-foreground mt-2 text-xs">An export holds at most {exportRows.toLocaleString()} events of this search.</p>
        </div>
        <div className={selected === null ? 'hidden lg:block' : ''}>
          {selected !== null ? (
            <div className="lg:sticky lg:top-20">
              <Detail event={selected} onClose={() => setSelected(null)} onFilter={update} />
            </div>
          ) : (
            <p className="text-muted-foreground border-border rounded-md border border-dashed p-8 text-center text-sm">
              Choose an event to see who, from where, and what changed.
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
