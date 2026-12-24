import { ArrowLeft, ExternalLink, Plus, Search } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';

import { AppIcon } from '@/admin-applications/AppIcon';
import { LEVEL_BADGES } from '@/admin-applications/minimum-sign-in';
import { MinimumSignInPanel } from '@/admin-applications/MinimumSignInPanel';
import { NewApplicationForm, RegistrationTab } from '@/admin-applications/RegistrationTab';
import { SecurityTab } from '@/admin-applications/SecurityTab';
import type { RegisteredApplication, RegistryResponse } from '@/admin-applications/types';
import { InviteCodes, InviteRules } from '@/admin-directory/access-list-parts';
import type { AccessGroup, AccessListResponse, GroupsResponse } from '@/admin-directory/types';
import { errorText } from '@/admin-directory/types';
import { ConfirmProvider } from '@/components/confirm-dialog';
import { TabList, tabIds } from '@/components/tab-list';
import { useConfirmDiscard } from '@/components/use-unsaved-changes';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';
import { focusAfterRender } from '@/lib/focus';
import { t, tn } from '@/lib/i18n';
import { webUrl } from '@/lib/safe-url';

type Filter = 'all' | 'disabled';
type Tab = 'security' | 'registration' | 'invitations' | 'codes';

const FILTERS: { id: Filter; label: string }[] = [
  { id: 'all', label: t('All') },
  { id: 'disabled', label: t('Disabled') },
];

const TABS: { id: Tab; label: string }[] = [
  { id: 'security', label: t('Security') },
  { id: 'registration', label: t('Registration') },
  { id: 'invitations', label: t('Invitations') },
  { id: 'codes', label: t('Invite codes') },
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
    primary: 'border-primary/40 text-ui-title',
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
      && (filter === 'all' || !application.enabled));
  }, [applications, search, filter]);

  return (
    <div className="border-border bg-card space-y-3 rounded-xl border p-3">
      <div className="flex gap-2">
        <div className="relative flex-1">
          <Search className="text-muted-foreground pointer-events-none absolute top-2.5 start-2.5 size-4" aria-hidden="true" />
          <Input aria-label={t('Search applications')} className="ps-8" placeholder={t('Search applications')} value={search} onChange={(event) => setSearch(event.target.value)} />
        </div>
        <Button type="button" size="icon" variant="outline" aria-label={t('Register an application')} title={t('Register an application')} onClick={onNew}><Plus /></Button>
      </div>
      <div role="group" aria-label={t('Show')} className="flex flex-wrap gap-1">
        {FILTERS.map((item) => (
          <button key={item.id} type="button" aria-pressed={filter === item.id} onClick={() => setFilter(item.id)}
            className={`rounded-full px-2.5 py-1 text-xs font-medium ${filter === item.id ? 'bg-primary text-primary-foreground' : 'bg-muted text-muted-foreground hover:text-foreground'}`}>
            {item.label}
          </button>
        ))}
      </div>
      <ul role="list" aria-label={t('Applications')} hidden={shown.length === 0} className="-mx-1 space-y-0.5">
        {shown.map((application) => (
          <li key={application.key}>
            <button type="button" id={`application-${application.key}`} onClick={() => onSelect(application)} aria-current={application.key === selectedKey ? 'true' : undefined}
              className="hover:bg-accent/60 aria-[current]:bg-accent flex w-full items-center gap-3 rounded-lg px-2 py-2 text-start outline-none focus-visible:ring-2">
              <AppIcon application={application} />
              <span className="min-w-0 flex-1">
                <span className={`block truncate text-sm font-medium ${application.enabled ? '' : 'text-muted-foreground'}`}>{application.name}</span>
                <span className="text-muted-foreground block truncate text-xs">
                  {tn(application.people, ':count person|:count people')} · {application.key}
                </span>
              </span>
              <span className="flex flex-col items-end gap-1">
                {!application.enabled ? <Badge tone="warning">{t('Disabled')}</Badge> : null}
              </span>
            </button>
          </li>
        ))}
      </ul>
      {shown.length === 0 ? <p className="text-muted-foreground px-2 py-6 text-center text-sm">{applications.length === 0 ? t('No applications are registered.') : t('Nothing matches.')}</p> : null}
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
  const onErrorRef = useRef(onError);
  onErrorRef.current = onError;
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);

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
      await onChanged(granted + revoked > 0 ? `${message} ${t(':granted grants added, :revoked removed.', { granted, revoked })}` : message);
    } catch (caught) {
      onError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  const summary = { key: application.key, name: application.name, entry_count: list?.entries.length ?? 0 };

  return (
    <div className="space-y-5">
      <button type="button" className="text-muted-foreground hover:text-foreground flex items-center gap-1 text-sm lg:hidden" onClick={onBack}>
        <ArrowLeft className="size-4 rtl:rotate-180" aria-hidden="true" /> {t('All applications')}
      </button>
      <header className="flex items-start gap-4">
        <AppIcon application={application} size="lg" />
        <div className="min-w-0 flex-1">
          <h2 ref={heading} tabIndex={-1} className="truncate text-xl font-semibold outline-none">{application.name}</h2>
          <p className="text-muted-foreground flex flex-wrap items-center gap-x-2 text-sm">
            <span className="font-mono">{application.key}</span>
            <a href={webUrl(application.launch_url)} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 truncate hover:underline">
              {application.launch_url} <ExternalLink className="size-3" aria-hidden="true" />
            </a>
          </p>
          <div className="mt-2 flex flex-wrap gap-1">
            {application.enabled ? null : <Badge tone="warning">{t('Disabled')}</Badge>}
            {application.minimum_sign_in !== null ? <Badge>{t(LEVEL_BADGES[application.minimum_sign_in])}</Badge> : null}
            {application.sign_up_enabled ? <Badge>{t('Sign-up enabled')}</Badge> : null}
            <Badge>{tn(application.people, ':count person|:count people')}</Badge>
          </div>
        </div>
      </header>

      <TabList label={application.name} idPrefix="app" items={TABS} value={tab} onChange={onTab} />

      <div role="tabpanel" id={tabIds('app', tab).panel} aria-labelledby={tabIds('app', tab).tab}>
        {tab === 'registration' ? (
          <RegistrationTab key={application.key} application={application} registry={registry} onSaved={onApplication} onError={onError} />
        ) : list === null ? (
          <p className="text-muted-foreground text-sm">{t('Loading…')}</p>
        ) : tab === 'security' ? (
          <div className="space-y-6">
            <SecurityTab key={application.key} application={application} list={list} groups={groups} base={base}
              onList={setList} onReload={reload} onChanged={onChanged} onError={onError} />
            <MinimumSignInPanel key={`${application.key}-minimum`} application={application} onChanged={onChanged} onError={onError} />
          </div>
        ) : tab === 'invitations' ? (
          <InviteRules summary={summary} list={list} groups={groups} base={base} busy={busy} run={run} />
        ) : (
          <InviteCodes summary={summary} list={list} base={base} busy={busy} run={run} />
        )}
      </div>
    </div>
  );
}

function ApplicationsPage() {
  const confirmDiscard = useConfirmDiscard();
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

  /** Runs a navigation that would unmount staged changes only once the person agrees to drop them. */
  function leaving(navigate: () => void): void {
    void confirmDiscard().then((discard) => { if (discard) navigate(); });
  }

  return (
    <main className="mx-auto max-w-7xl space-y-6 px-4 py-8">
      <header>
        <h1 className="ui-page-title">{t('Applications')}</h1>
        <p className="text-muted-foreground mt-1 max-w-3xl text-sm">
          {t('Who may sign in to each application, and how it appears in launchers. What people can do inside an application stays with the application.')}
        </p>
      </header>

      <div aria-live="polite">
        {error !== null ? <p className="border-destructive bg-destructive/10 text-destructive rounded-md border p-3 text-sm" role="alert">{error}</p> : null}
        {message !== null ? <p className="border-success bg-success/10 text-success rounded-md border p-3 text-sm">{message}</p> : null}
      </div>

      <div className="grid grid-cols-[minmax(0,1fr)] gap-6 lg:grid-cols-[22rem_minmax(0,1fr)]">
        <div className={selected !== null || creating ? 'hidden lg:block' : ''}>
          <ApplicationsList applications={registry.applications} selectedKey={selected?.key ?? null} onSelect={(application) => (application.key === selected?.key ? undefined : leaving(() => select(application)))}
            onNew={() => leaving(() => { setSelection({ key: null, tab: 'security' }); setCreating(true); })} />
        </div>
        <div className={selected === null && !creating ? 'hidden lg:block' : ''}>
          {creating ? (
            <NewApplicationForm registry={registry} onError={reportError} onCancel={() => setCreating(false)}
              onCreated={async (application) => {
                await changed(t(':application is registered. Nobody can sign in to it until its access list allows them.', { application: application.name }));
                setCreating(false);
                setSelection({ key: application.key, tab: 'registration' });
              }} />
          ) : selected !== null ? (
            <ApplicationDetail key={selected.key} application={selected} registry={registry} groups={groups} tab={selection.tab}
              onTab={(tab) => (tab === selection.tab ? undefined : leaving(() => setSelection((current) => ({ ...current, tab }))))}
              onBack={() => leaving(() => { select(null); focusAfterRender(`application-${selected.key}`); })}
              onApplication={async (application, next) => {
                setRegistry((current) => ({ ...current, applications: current.applications.map((item) => item.key === application.key ? application : item) }));
                await changed(next);
              }}
              onChanged={changed} onError={reportError} />
          ) : (
            <p className="text-muted-foreground border-border rounded-md border border-dashed p-8 text-center text-sm">
              {t('Choose an application to see who may sign in, its registration and its invitations.')}
            </p>
          )}
        </div>
      </div>
    </main>
  );
}

const mount = document.getElementById('applications-admin-mount');
if (mount !== null) {
  createRoot(mount).render(<ConfirmProvider><ApplicationsPage /></ConfirmProvider>);
}
