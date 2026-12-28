import { tabIds, Tabs } from 'bwh-ui';
import { useCallback, useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';

import { directoryDraft, DRAFT_KEY } from '@/admin-directory/draft';
import { GroupsPanel } from '@/admin-directory/GroupsPanel';
import { NewPersonForm } from '@/admin-directory/NewPersonForm';
import { PeopleList } from '@/admin-directory/PeopleList';
import { PersonDetail, type PersonTab, personTabFrom } from '@/admin-directory/PersonDetail';
import type { DirectoryQuery } from '@/admin-directory/query';
import { listQueryString, pageQueryString, readQuery } from '@/admin-directory/query';
import type { AccessGroup, DirectoryDraft, DirectoryResponse, DirectoryUser, GroupsResponse, NewPersonDraft, PersonDraft } from '@/admin-directory/types';
import { errorText } from '@/admin-directory/types';
import { ConfirmProvider } from '@/components/confirm-dialog';
import { SignInAgainBar, useFreshSignIn } from '@/components/sign-in-again';
import { useConfirmDiscard } from '@/components/use-unsaved-changes';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';
import { focusAfterRender } from '@/lib/focus';
import { saveDraftState, takeDraft } from '@/lib/form-draft';
import { t } from '@/lib/i18n';
import { markNav, onNav } from '@/lib/shell-nav';

const PER_PAGE = 50;
const SEARCH_DELAY_MS = 300;

type Tab = 'people' | 'groups' | 'new';

const TABS: { id: Tab; label: string }[] = [
  { id: 'people', label: t('People') },
  { id: 'groups', label: t('Groups') },
  { id: 'new', label: t('Add a person') },
];

/** The sidebar opens Groups by address: /admin/users?tab=groups. */
function initialTab(search: string): Tab {
  const tab = new URLSearchParams(search).get('tab');

  return tab === 'groups' || tab === 'new' ? tab : 'people';
}

const EMPTY: DirectoryResponse = {
  users: [],
  clients: [],
  password_reset_available: false,
  pagination: { page: 1, per_page: PER_PAGE, total: 0, last_page: 1 },
};

function DirectoryAdminPage() {
  const confirmDiscard = useConfirmDiscard();
  const [tab, setTab] = useState<Tab>(() => initialTab(window.location.search));
  const [query, setQuery] = useState<DirectoryQuery>(() => readQuery(window.location.search));
  const [searchText, setSearchText] = useState(query.search);
  const [data, setData] = useState<DirectoryResponse>(EMPTY);
  const [groups, setGroups] = useState<AccessGroup[]>([]);
  const [selected, setSelected] = useState<DirectoryUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const fresh = useFreshSignIn('admin');
  // What was unsaved when the administrator left to sign in again, read once as the page opens.
  const [draft, setDraft] = useState<DirectoryDraft | null>(() => directoryDraft(takeDraft<unknown>(DRAFT_KEY)?.meta));
  const personDraft = useRef<(() => PersonDraft | null) | null>(null);
  const newPersonDraft = useRef<(() => NewPersonDraft | null) | null>(null);
  const [message, setMessage] = useState<string | null>(() => draft === null ? null : t('You signed in again. What you had typed is still here: save it to finish.'));

  // The forms now hold their own edits. Drop the initial values after the selected
  // person loads so reopening their detail cannot bring discarded changes back.
  useEffect(() => {
    if (draft !== null && (query.subject === null || selected !== null)) setDraft(null);
  }, [draft, query.subject, selected]);

  /** Keep what is unsaved in this tab while the administrator signs in again. Never a password. */
  function stageDraft(): void {
    const person = personDraft.current?.() ?? undefined;
    const created = newPersonDraft.current?.() ?? undefined;
    const staged = directoryDraft({ person, created });
    if (staged !== null) saveDraftState<DirectoryDraft>(DRAFT_KEY, staged);
  }

  const updateQuery = useCallback((next: Partial<DirectoryQuery>): void => {
    setQuery((current) => ({ ...current, ...next }));
  }, []);

  // The address follows the view, so a reload or a shared link reopens it.
  useEffect(() => {
    const search = new URLSearchParams(pageQueryString(query));
    if (tab !== 'people') search.set('tab', tab);
    const text = search.toString();
    window.history.replaceState(null, '', `${window.location.pathname}${text === '' ? '' : `?${text}`}`);
    // The sidebar's People and Groups are this page's tabs.
    markNav(tab === 'groups' ? 'groups' : 'people');
  }, [query, tab]);

  useEffect(() => {
    const offPeople = onNav('people', () => setTab('people'));
    const offGroups = onNav('groups', () => setTab('groups'));

    return () => { offPeople(); offGroups(); };
  }, []);

  useEffect(() => {
    if (searchText.trim() === query.search.trim()) return undefined;
    const timer = window.setTimeout(() => updateQuery({ search: searchText, page: 1 }), SEARCH_DELAY_MS);

    return () => window.clearTimeout(timer);
  }, [searchText, query.search, updateQuery]);

  const listRequest = listQueryString(query, PER_PAGE);
  // A refresh after a change runs from an older render, so the loader reads the view that is
  // on screen now, and only the newest request for that view may update the page.
  const currentListRequest = useRef(listRequest);
  currentListRequest.current = listRequest;
  const listGeneration = useRef(0);
  const loadList = useCallback(async (): Promise<void> => {
    const request = currentListRequest.current;
    const generation = ++listGeneration.current;
    const current = (): boolean => generation === listGeneration.current && request === currentListRequest.current;
    setLoading(true);
    try {
      const response = await fetchWrapper.get(appPath(`/api/admin/users${request}`)) as DirectoryResponse;
      if (current()) {
        setData(response);
      }
    } finally {
      if (generation === listGeneration.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadList().catch((caught) => setError(errorText(caught)));
  }, [listRequest, loadList]);

  const loadGroups = useCallback(async (): Promise<void> => {
    setGroups(((await fetchWrapper.get(appPath('/api/admin/groups'))) as GroupsResponse).groups);
  }, []);

  const [personTab, setPersonTab] = useState<PersonTab>(() => personTabFrom(window.location.search));
  // The open person's tab rides along in the address (after the view's own query, above), so a
  // reload or a sign-in again comes back to it.
  useEffect(() => {
    const search = new URLSearchParams(window.location.search);
    if (query.subject !== null && personTab !== 'access') search.set('section', personTab);
    else search.delete('section');
    const text = search.toString();
    window.history.replaceState(null, '', `${window.location.pathname}${text === '' ? '' : `?${text}`}${window.location.hash}`);
  }, [query, tab, personTab]);
  const selectedRef = useRef<DirectoryUser | null>(null);
  selectedRef.current = selected;
  // Bumped whenever the open person changes, so a read started for someone else is dropped.
  const selectionGeneration = useRef(0);

  /** Opening a person by address: a row click already holds them; a link or reload asks by subject. */
  const loadSelected = useCallback(async (subject: string | null): Promise<void> => {
    if (subject === null) {
      setSelected(null);
      return;
    }
    if (selectedRef.current?.subject === subject) {
      return;
    }
    const generation = ++selectionGeneration.current;
    const params = new URLSearchParams({ subject, per_page: '1' });
    const response = await fetchWrapper.get(appPath(`/api/admin/users?${params.toString()}`)) as DirectoryResponse;
    if (generation !== selectionGeneration.current) {
      return;
    }
    setSelected(response.users[0] ?? null);
    if (response.users.length === 0) {
      setError(t('No provider account has that subject.'));
    }
  }, []);


  useEffect(() => {
    void loadGroups().catch((caught) => setError(errorText(caught)));
  }, [loadGroups]);

  useEffect(() => {
    void loadSelected(query.subject).catch((caught) => setError(errorText(caught)));
  }, [query.subject, loadSelected]);

  function open(person: DirectoryUser | null): void {
    selectionGeneration.current++;
    selectedRef.current = person;
    setSelected(person);
    updateQuery({ subject: person?.subject ?? null });
  }

  async function changed(nextMessage: string): Promise<void> {
    setError(null);
    setMessage(nextMessage);
    try {
      await Promise.all([loadList(), loadGroups()]);
      const current = selectedRef.current;
      if (current !== null) {
        const generation = selectionGeneration.current;
        try {
          const refreshed = ((await fetchWrapper.get(appPath(`/api/admin/users/${current.id}`))) as { user: DirectoryUser }).user;
          if (generation === selectionGeneration.current) {
            setSelected(refreshed);
          }
        } catch {
          // Deleted: there is nobody left to show, unless another person was opened meanwhile.
          if (generation === selectionGeneration.current) {
            open(null);
          }
        }
      }
    } catch (caught) {
      setError(errorText(caught));
    }
  }

  function reportError(nextError: string): void {
    setMessage(null);
    setError(nextError);
  }

  return (
    <main className="mx-auto max-w-7xl space-y-6 px-4 py-8">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="ui-page-title">{t('People and groups')}</h1>
          <p className="text-muted-foreground mt-1 max-w-3xl text-sm">
            {t('Manage provider accounts, credentials and groups here; who may sign in to each application is set on its access list. Each connected application owns its own accounts and permissions.')}
          </p>
        </div>
      </header>

      <SignInAgainBar state={fresh} afterRefusal onNavigate={stageDraft}
        title={t("Sign in again to change a person's sign-in, access or administration")}
        unavailableTitle={t("You can't change a person's sign-in, access or administration here")}
        detail={t("Creating or reactivating an account, changing an address or password, giving access, and changing administrators, emergency access or linked sign-ins need a recent sign-in. Taking access away doesn't. What you typed is kept in this tab, except passwords, and you will come straight back here.")} />

      <div aria-live="polite">
        {error ? <p className="border-destructive bg-destructive/10 text-destructive rounded-md border p-3 text-sm" role="alert">{error}</p> : null}
        {message ? <p className="border-success bg-success/10 text-success rounded-md border p-3 text-sm">{message}</p> : null}
      </div>

      <Tabs label={t('Directory')} idPrefix="directory" items={TABS} value={tab} onChange={setTab} />

      <div role="tabpanel" id={tabIds('directory', 'people').panel} aria-labelledby={tabIds('directory', 'people').tab} hidden={tab !== 'people'}>
        <div className="grid grid-cols-[minmax(0,1fr)] gap-6 lg:grid-cols-[22rem_minmax(0,1fr)]">
          <div className={selected !== null ? 'hidden lg:block' : ''}>
            <PeopleList query={query} searchText={searchText} onSearchText={setSearchText} onQuery={updateQuery}
              people={data.users} pagination={data.pagination} loading={loading} groups={groups}
              selectedSubject={selected?.subject ?? null}
              onSelect={(person) => (person.id === selected?.id ? undefined : void confirmDiscard().then((discard) => { if (discard) open(person); }))} />
          </div>
          <div className={selected === null ? 'hidden lg:block' : ''}>
            {selected !== null ? (
              <PersonDetail key={selected.id} user={selected} clients={data.clients} groups={groups}
                passwordResetAvailable={data.password_reset_available} tab={personTab} onTab={setPersonTab} onBack={() => void confirmDiscard().then((discard) => { if (discard) { open(null); focusAfterRender(`person-${selected.id}`); } })}
                draft={draft?.person} draftSource={personDraft} onChanged={changed} onError={reportError} />
            ) : (
              <p className="text-muted-foreground border-border rounded-md border border-dashed p-8 text-center text-sm">
                {t('Choose a person to see their sign-in, applications and groups.')}
              </p>
            )}
          </div>
        </div>
      </div>

      <div role="tabpanel" id={tabIds('directory', 'groups').panel} aria-labelledby={tabIds('directory', 'groups').tab} hidden={tab !== 'groups'}>
        <GroupsPanel groups={groups} onChanged={changed} onError={reportError}
          onShowMembers={(group) => {
            // Close any open person, or a narrow screen keeps showing them instead of the members.
            selectionGeneration.current++;
            selectedRef.current = null;
            setSelected(null);
            setSearchText('');
            updateQuery({ group: group.id, search: '', status: '', page: 1, subject: null });
            setTab('people');
          }} />
      </div>

      <div role="tabpanel" id={tabIds('directory', 'new').panel} aria-labelledby={tabIds('directory', 'new').tab} hidden={tab !== 'new'}>
        <NewPersonForm clients={data.clients} onError={reportError} draft={draft?.created} draftSource={newPersonDraft}
          onCreated={async (person, nextMessage) => {
            open(person);
            await changed(nextMessage);
            setTab('people');
          }} />
      </div>
    </main>
  );
}

const mount = document.getElementById('directory-admin-mount');
if (mount) {
  createRoot(mount).render(<ConfirmProvider><DirectoryAdminPage /></ConfirmProvider>);
}
