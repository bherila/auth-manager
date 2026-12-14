import { ArrowLeft, ExternalLink, Plus, Search } from 'lucide-react';
import { KeyboardEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';

import { AppIcon } from '@/admin-applications/AppIcon';
import { NewApplicationForm, RegistrationTab } from '@/admin-applications/RegistrationTab';
import { SecurityTab } from '@/admin-applications/SecurityTab';
import type { RegisteredApplication, RegistryResponse } from '@/admin-applications/types';
import { InviteCodes, InviteRules } from '@/admin-directory/access-list-parts';
import type { AccessGroup, AccessListResponse, GroupsResponse } from '@/admin-directory/types';
import { errorText } from '@/admin-directory/types';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';
import { webUrl } from '@/lib/safe-url';

type Filter = 'all' | 'list' | 'grants' | 'disabled';
type Tab = 'security' | 'registration' | 'invitations' | 'codes';

const FILTERS: { id: Filter; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'list', label: 'Access list' },
  { id: 'grants', label: 'Grants and groups' },
  { id: 'disabled', label: 'Disabled' },
];

const TABS: { id: Tab; label: string }[] = [
  { id: 'security', label: 'Security' },
  { id: 'registration', label: 'Registration' },
  { id: 'invitations', label: 'Invitations' },
  { id: 'codes', label: 'Invite codes' },
];

function readInitial(): RegistryResponse {
  try {
    return JSON.parse(document.getElementById('applications-admin-data')?.textContent ?? '') as RegistryResponse;
  } catch {
    return { applications: [], clients: [], launch_enabled: false, icon_lookup: false };
  }
}

function readSelection(): { key: string | null; tab: Tab } {
  const params = new URLSearchParams(window.location.search);
  const tab = params.get('tab');

  return { key: params.get('app'), tab: TABS.some((item) => item.id === tab) ? tab as Tab : 'security' };
}

function Badge({ children, tone = 'muted' }: { children: React.ReactNode; tone?: 'muted' | 'primary' | 'warning' }) {
  const tones = {
    muted: 'border-border text-muted-foreground',
    primary: 'border-primary/40 text-primary',
    warning: 'border-amber-300 text-amber-800 dark:border-amber-800 dark:text-amber-300',
  };

  return <span className={`rounded-full border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${tones[tone]}`}>{children}</span>;
}

function ApplicationsList({ applications, selectedKey, onSelect, onNew }: {
  applications: RegisteredApplication[];
  selectedKey: string | null;
  onSelect: (application: RegisteredApplication) => void;
  onNew: () => void;
}) {
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const shown = useMemo(() => {
    const text = search.trim().toLowerCase();

    return applications.filter((application) => (text === '' || application.name.toLowerCase().includes(text) || application.key.includes(text) || application.launch_url.toLowerCase().includes(text))
      && (filter === 'all'
        || (filter === 'list' && application.access_list_active)
        || (filter === 'grants' && !application.access_list_active)
        || (filter === 'disabled' && !application.enabled)));
  }, [applications, search, filter]);

  return (
    <div className="border-border bg-card space-y-3 rounded-xl border p-3">
      <div className="flex gap-2">
        <div className="relative flex-1">
          <Search className="text-muted-foreground pointer-events-none absolute top-2.5 left-2.5 size-4" aria-hidden="true" />
          <Input aria-label="Search applications" className="pl-8" placeholder="Search applications" value={search} onChange={(event) => setSearch(event.target.value)} />
        </div>
        <Button type="button" size="icon" variant="outline" aria-label="Register an application" title="Register an application" onClick={onNew}><Plus /></Button>
      </div>
      <div role="radiogroup" aria-label="Show" className="flex flex-wrap gap-1">
        {FILTERS.map((item) => (
          <button key={item.id} type="button" role="radio" aria-checked={filter === item.id} onClick={() => setFilter(item.id)}
            className={`rounded-full px-2.5 py-1 text-xs font-medium ${filter === item.id ? 'bg-primary text-primary-foreground' : 'bg-muted text-muted-foreground hover:text-foreground'}`}>
            {item.label}
          </button>
        ))}
      </div>
      <ul role="listbox" aria-label="Applications" className="-mx-1 space-y-0.5">
        {shown.map((application) => (
          <li key={application.key} role="option" aria-selected={application.key === selectedKey} tabIndex={0}
            onClick={() => onSelect(application)}
            onKeyDown={(event: KeyboardEvent<HTMLLIElement>) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); onSelect(application); } }}
            className="hover:bg-accent/60 aria-selected:bg-accent flex cursor-pointer items-center gap-3 rounded-lg px-2 py-2 outline-none focus-visible:ring-2">
            <AppIcon application={application} />
            <span className="min-w-0 flex-1">
              <span className={`block truncate text-sm font-medium ${application.enabled ? '' : 'text-muted-foreground'}`}>{application.name}</span>
              <span className="text-muted-foreground block truncate text-xs">
                {application.people} {application.people === 1 ? 'person' : 'people'} · {application.key}
              </span>
            </span>
            <span className="flex flex-col items-end gap-1">
              {application.access_list_active ? <Badge tone="primary">Access list</Badge> : <Badge>Grants</Badge>}
              {!application.enabled ? <Badge tone="warning">Disabled</Badge> : null}
            </span>
          </li>
        ))}
        {shown.length === 0 ? <li className="text-muted-foreground px-2 py-6 text-center text-sm">{applications.length === 0 ? 'No applications are registered.' : 'Nothing matches.'}</li> : null}
      </ul>
    </div>
  );
}

interface DetailProps {
  application: RegisteredApplication;
  registry: RegistryResponse;
  groups: AccessGroup[];
  tab: Tab;
  onTab: (tab: Tab) => void;
  onBack: () => void;
  onApplication: (application: RegisteredApplication, message: string) => Promise<void>;
  onChanged: (message: string) => Promise<void>;
  onError: (message: string) => void;
}

function ApplicationDetail({ application, registry, groups, tab, onTab, onBack, onApplication, onChanged, onError }: DetailProps) {
  const base = appPath(`/api/admin/applications/${encodeURIComponent(application.key)}/access`);
  const [list, setList] = useState<AccessListResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const tabRefs = useRef<Record<Tab, HTMLButtonElement | null>>({ security: null, registration: null, invitations: null, codes: null });
  const onErrorRef = useRef(onError);
  onErrorRef.current = onError;

  const load = useCallback(async (): Promise<void> => {
    setList(await fetchWrapper.get(base) as AccessListResponse);
  }, [base]);

  useEffect(() => {
    void load().catch((caught) => onErrorRef.current(errorText(caught)));
  }, [load]);

  const reload = useCallback(async (): Promise<void> => {
    await load();
    await onChanged('');
  }, [load, onChanged]);

  async function run(action: () => Promise<unknown>, message: string): Promise<void> {
    setBusy(true);
    try {
      const response = await action() as AccessListResponse | undefined;
      if (response?.entries !== undefined) setList(response);
      else await load();
      const granted = response?.changed?.granted.length ?? 0;
      const revoked = response?.changed?.revoked.length ?? 0;
      await onChanged(granted + revoked > 0 ? `${message} ${granted} grants added, ${revoked} removed.` : message);
    } catch (caught) {
      onError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  function onTabKey(event: KeyboardEvent<HTMLButtonElement>, index: number): void {
    const step = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0;
    if (step === 0) return;
    event.preventDefault();
    const next = TABS[(index + step + TABS.length) % TABS.length].id;
    onTab(next);
    tabRefs.current[next]?.focus();
  }

  const summary = { key: application.key, name: application.name, access_list_active: application.access_list_active, entry_count: list?.entries.length ?? 0 };
  const needsList = (
    <p className="text-muted-foreground border-border rounded-md border border-dashed p-4 text-sm">
      Invite rules and codes belong to an access list. Switch {application.name} to its list on the Security tab first.
    </p>
  );

  return (
    <div className="space-y-5">
      <button type="button" className="text-muted-foreground hover:text-foreground flex items-center gap-1 text-sm lg:hidden" onClick={onBack}>
        <ArrowLeft className="size-4" aria-hidden="true" /> All applications
      </button>
      <header className="flex items-start gap-4">
        <AppIcon application={application} size="lg" />
        <div className="min-w-0 flex-1">
          <h2 className="truncate text-xl font-semibold">{application.name}</h2>
          <p className="text-muted-foreground flex flex-wrap items-center gap-x-2 text-sm">
            <span className="font-mono">{application.key}</span>
            <a href={webUrl(application.launch_url)} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 truncate hover:underline">
              {application.launch_url} <ExternalLink className="size-3" aria-hidden="true" />
            </a>
          </p>
          <div className="mt-2 flex flex-wrap gap-1">
            {application.access_list_active ? <Badge tone="primary">Access list</Badge> : <Badge>Grants and groups</Badge>}
            {application.enabled ? null : <Badge tone="warning">Disabled</Badge>}
            {application.sign_up_enabled ? <Badge>Sign-up enabled</Badge> : null}
            <Badge>{application.people} {application.people === 1 ? 'person' : 'people'}</Badge>
          </div>
        </div>
      </header>

      <div role="tablist" aria-label={application.name} className="border-border flex gap-1 overflow-x-auto border-b">
        {TABS.map((item, index) => (
          <button key={item.id} ref={(element) => { tabRefs.current[item.id] = element; }} type="button" role="tab"
            id={`app-tab-${item.id}`} aria-controls={`app-panel-${item.id}`} aria-selected={tab === item.id} tabIndex={tab === item.id ? 0 : -1}
            onClick={() => onTab(item.id)} onKeyDown={(event) => onTabKey(event, index)}
            className={`-mb-px border-b-2 px-3 py-2 text-sm font-medium whitespace-nowrap outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 ${tab === item.id ? 'border-primary' : 'text-muted-foreground border-transparent hover:text-foreground'}`}>
            {item.label}
          </button>
        ))}
      </div>

      <div role="tabpanel" id={`app-panel-${tab}`} aria-labelledby={`app-tab-${tab}`}>
        {tab === 'registration' ? (
          <RegistrationTab key={application.key} application={application} registry={registry} onSaved={onApplication} onError={onError} />
        ) : list === null ? (
          <p className="text-muted-foreground text-sm">Loading…</p>
        ) : tab === 'security' ? (
          <SecurityTab key={application.key} application={application} list={list} groups={groups} base={base}
            onList={setList} onReload={reload} onChanged={onChanged} onError={onError} />
        ) : !list.application.access_list_active ? needsList : tab === 'invitations' ? (
          <InviteRules summary={summary} list={list} groups={groups} base={base} busy={busy} run={run} />
        ) : (
          <InviteCodes summary={summary} list={list} base={base} busy={busy} run={run} />
        )}
      </div>
    </div>
  );
}

function ApplicationsPage() {
  const [registry, setRegistry] = useState<RegistryResponse>(readInitial);
  const [groups, setGroups] = useState<AccessGroup[]>([]);
  const [selection, setSelection] = useState(readSelection);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const loadRegistry = useCallback(async (): Promise<void> => {
    setRegistry(await fetchWrapper.get(appPath('/api/admin/applications')) as RegistryResponse);
  }, []);

  useEffect(() => {
    void fetchWrapper.get(appPath('/api/admin/groups'))
      .then((response) => setGroups((response as GroupsResponse).groups))
      .catch((caught) => setError(errorText(caught)));
  }, []);

  useEffect(() => {
    const params = new URLSearchParams();
    if (selection.key !== null) params.set('app', selection.key);
    if (selection.key !== null && selection.tab !== 'security') params.set('tab', selection.tab);
    const text = params.toString();
    window.history.replaceState(null, '', `${window.location.pathname}${text === '' ? '' : `?${text}`}`);
  }, [selection]);

  const selected = registry.applications.find((application) => application.key === selection.key) ?? null;

  const changed = useCallback(async (next: string): Promise<void> => {
    setError(null);
    if (next !== '') setMessage(next);
    try {
      await loadRegistry();
    } catch (caught) {
      setError(errorText(caught));
    }
  }, [loadRegistry]);

  function reportError(next: string): void {
    setMessage(null);
    setError(next);
  }

  function select(application: RegisteredApplication | null): void {
    setCreating(false);
    setSelection((current) => ({ key: application?.key ?? null, tab: application === null ? 'security' : current.tab }));
  }

  return (
    <main className="mx-auto max-w-7xl space-y-6 px-4 py-8">
      <header>
        <p className="text-primary text-sm font-semibold">Administration</p>
        <h1 className="text-2xl font-bold tracking-tight">Applications</h1>
        <p className="text-muted-foreground mt-1 max-w-3xl text-sm">
          Who may sign in to each application, and how it appears in launchers. What people can do inside an application stays with the application.
        </p>
      </header>

      <div aria-live="polite">
        {error !== null ? <p className="border-destructive bg-destructive/10 text-destructive rounded-md border p-3 text-sm" role="alert">{error}</p> : null}
        {message !== null ? <p className="border-success bg-success/10 text-success rounded-md border p-3 text-sm">{message}</p> : null}
      </div>

      <div className="grid gap-6 lg:grid-cols-[22rem_minmax(0,1fr)]">
        <div className={selected !== null || creating ? 'hidden lg:block' : ''}>
          <ApplicationsList applications={registry.applications} selectedKey={selected?.key ?? null} onSelect={select}
            onNew={() => { setSelection({ key: null, tab: 'security' }); setCreating(true); }} />
        </div>
        <div className={selected === null && !creating ? 'hidden lg:block' : ''}>
          {creating ? (
            <NewApplicationForm registry={registry} onError={reportError} onCancel={() => setCreating(false)}
              onCreated={async (application) => {
                await changed(`${application.name} is registered. Nobody can sign in to it until a grant, group or access list allows them.`);
                setCreating(false);
                setSelection({ key: application.key, tab: 'registration' });
              }} />
          ) : selected !== null ? (
            <ApplicationDetail key={selected.key} application={selected} registry={registry} groups={groups} tab={selection.tab}
              onTab={(tab) => setSelection((current) => ({ ...current, tab }))} onBack={() => select(null)}
              onApplication={async (application, next) => {
                setRegistry((current) => ({ ...current, applications: current.applications.map((item) => item.key === application.key ? application : item) }));
                await changed(next);
              }}
              onChanged={changed} onError={reportError} />
          ) : (
            <p className="text-muted-foreground border-border rounded-md border border-dashed p-8 text-center text-sm">
              Choose an application to see who may sign in, its registration and its invitations.
            </p>
          )}
        </div>
      </div>
    </main>
  );
}

const mount = document.getElementById('applications-admin-mount');
if (mount !== null) {
  createRoot(mount).render(<ApplicationsPage />);
}
