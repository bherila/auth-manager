import { tabIds, Tabs } from 'bwh-ui';
import { ArrowLeft } from 'lucide-react';
import { FormEvent, ReactNode, useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import { type ConfirmOptions, useConfirm } from '@/components/confirm-dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { UnsavedBar } from '@/components/unsaved-bar';
import { useUnsavedChanges } from '@/components/use-unsaved-changes';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';
import { formatDateTime, formatList, t, tn } from '@/lib/i18n';
import { tx } from '@/lib/i18n-nodes';

import { joinedThrough } from './group-nesting';
import { ImpersonationPanel } from './ImpersonationPanel';
import { NOTHING_STAGED, planAccessChanges, type StagedAccess, stagedCount, unstage } from './person-access-changes';
import { EmergencyDesignation, PersonFederation } from './PersonFederation';
import { PersonApplications } from './PersonApplications';
import { PersonMerges } from './PersonMerges';
import { StatusPill } from './StatusPill';
import type { AccessGroup, DirectoryUser, DraftSource, OAuthClient, Outcome, PersonDraft } from './types';
import { errorText, passwordMinLength } from './types';

export type PersonTab = 'access' | 'profile' | 'sign-in' | 'administration';

/** The person tab an address names (`?section=`), so a reload or a sign-in again reopens it. */
export function personTabFrom(search: string): PersonTab {
  const section = new URLSearchParams(search).get('section');

  return section === 'profile' || section === 'sign-in' || section === 'administration' ? section : 'access';
}

const TABS: { id: PersonTab; label: string }[] = [
  { id: 'access', label: t('Access') },
  { id: 'profile', label: t('Profile') },
  { id: 'sign-in', label: t('Sign-in') },
  { id: 'administration', label: t('Administration') },
];

interface PersonDetailProps extends Outcome {
  user: DirectoryUser;
  clients: OAuthClient[];
  groups: AccessGroup[];
  passwordResetAvailable: boolean;
  /** The open tab, kept by the page so it stays put while moving between people. */
  tab: PersonTab;
  onTab: (tab: PersonTab) => void;
  onBack: () => void;
  /** What was unsaved before a sign-in again; used only when it is this person's. */
  draft?: PersonDraft;
  /** The draft is in the form now, so the page must not offer it again. */
  onDraftRestored?: () => void;
  draftSource?: DraftSource<PersonDraft>;
}

function Section({ id, title, description, children }: { id: string; title: string; description?: string; children: ReactNode }) {
  return (
    <section aria-labelledby={id} className="border-border space-y-3 border-t pt-5 first:border-t-0 first:pt-0">
      <div>
        <h3 id={id} className="text-sm font-semibold">{title}</h3>
        {description ? <p className="text-muted-foreground mt-1 text-xs">{description}</p> : null}
      </div>
      {children}
    </section>
  );
}

function Unsaved() {
  return <span className="text-ui-title ms-1 text-[11px] font-medium">{t('Unsaved')}</span>;
}

/**
 * Everything about one person, split into tabs. Access changes (groups and grants on
 * unregistered clients) are staged and saved together with Apply; buttons that name an
 * action, such as Set password or Delete account, act at once after any confirmation.
 */
export function PersonDetail({ user, clients, groups, passwordResetAvailable, tab, onTab, onBack, onChanged, onError, draft, onDraftRestored, draftSource }: PersonDetailProps) {
  // Only this person's own draft, and only the address and access they had staged.
  const restored = draft?.userId === user.id ? draft : undefined;
  const [name, setName] = useState(user.name);
  const [email, setEmail] = useState(restored?.email ?? user.email);
  const [password, setPassword] = useState('');
  const [passwordConfirmation, setPasswordConfirmation] = useState('');
  const [busy, setBusy] = useState(false);
  const [staged, setStaged] = useState<StagedAccess>(restored ? { groups: restored.groups, clients: restored.clients } : NOTHING_STAGED);
  const [applied, setApplied] = useState(0);
  // Staged for a sign-in again: it is kept, so leaving must not ask about discarding it.
  const [leaving, setLeaving] = useState(false);
  const confirm = useConfirm();
  const unregistered = clients.filter((client) => client.application_key === null);
  const heading = useRef<HTMLHeadingElement>(null);
  const key = `person-${user.id}`;

  const wasRestored = restored !== undefined;
  useEffect(() => {
    if (wasRestored) onDraftRestored?.();
  }, [wasRestored, onDraftRestored]);

  useEffect(() => setName(user.name), [user.name]);
  const shownEmail = useRef(user.email);
  useEffect(() => {
    // Follow the saved address when it changes, not on the first render, which may hold a draft.
    if (shownEmail.current === user.email) return;
    shownEmail.current = user.email;
    setEmail(user.email);
  }, [user.email]);
  // Opening a person moves focus to them, so a keyboard or screen-reader user lands where the content changed.
  useEffect(() => heading.current?.focus(), [user.id]);

  async function run(action: () => Promise<unknown>, message: string): Promise<void> {
    setBusy(true);
    try {
      const result = await action();
      if (typeof result === 'object' && result !== null && 'redirect' in result && typeof result.redirect === 'string') {
        window.location.assign(result.redirect);
        return;
      }
      await onChanged(message);
    } catch (caught) {
      onError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  function confirmThen(question: ConfirmOptions, action: () => Promise<unknown>, message: string): void {
    void confirm(question).then((answer) => (answer ? run(action, message) : undefined));
  }

  function setEmailConfirmed(confirmed: boolean): Promise<unknown> {
    return fetchWrapper.put(appPath(`/api/admin/users/${user.id}/email-confirmation`), { confirmed, expected_revision: user.administration_revision });
  }

  async function updateName(event: FormEvent): Promise<void> {
    event.preventDefault();
    await run(() => fetchWrapper.patch(appPath(`/api/admin/users/${user.id}/name`), { name }), t('Provider display name was updated.'));
  }

  async function updateEmail(event: FormEvent): Promise<void> {
    event.preventDefault();
    const save = () => fetchWrapper.patch(appPath(`/api/admin/users/${user.id}/email`), { email });
    // Another capitalization is the same address, and signs nobody out.
    if (email.trim().toLowerCase() === user.email.trim().toLowerCase()) {
      await run(save, t("The email address of :name was updated.", { name: user.name }));
      return;
    }
    confirmThen(
      {
        title: t('Change the email address of :name to :email?', { name: user.name, email }),
        description: t('They are signed out of every application and browser, and connected assistants stop working until they connect them again. They sign in with the new address.'),
        confirmLabel: t('Change email'),
        destructive: true,
      },
      save,
      t('The email address of :name was updated and existing sessions and tokens were revoked.', { name: user.name }),
    );
  }

  async function resetPassword(event: FormEvent): Promise<void> {
    event.preventDefault();
    await run(
      () => fetchWrapper.put(appPath(`/api/admin/users/${user.id}/password`), { password, password_confirmation: passwordConfirmation }),
      t('The password of :name was reset and existing sessions and tokens were revoked.', { name: user.name }),
    );
    setPassword('');
    setPasswordConfirmation('');
  }

  function toggle<K extends string | number>(current: Record<K, boolean>, id: K, saved: boolean): Record<K, boolean> {
    const next = { ...current };
    const target = !(id in current ? current[id] : saved);
    if (target === saved) delete next[id];
    else next[id] = target;

    return next;
  }

  async function apply(): Promise<void> {
    const ops = planAccessChanges(staged, { userId: user.id, groups, clients: unregistered });
    if (ops.length === 0) return;
    if (ops.some((op) => op.removes) && !(await confirm({
      title: tn(ops.length, 'Apply :count change to the access of :name?|Apply :count changes to the access of :name?', { name: user.name }),
      description: t('Where a change takes access away, they are signed out of that application and their tokens for it are revoked.'),
      details: ops.map((op) => op.summary),
      confirmLabel: t('Apply'),
      destructive: true,
    }))) return;

    setBusy(true);
    let done = 0;
    try {
      for (const op of ops) {
        await (op.method === 'put' ? fetchWrapper.put(appPath(op.path), op.body) : fetchWrapper.delete(appPath(op.path), op.body));
        setStaged((current) => unstage(current, op.staged));
        done++;
      }
      await onChanged(tn(done, ':count change to the access of :name was applied.|:count changes to the access of :name were applied.', { name: user.name }));
    } catch (caught) {
      // What went through is saved and unstaged; the rest stays staged for another try.
      await onChanged(t(':done of :total changes were applied.', { done, total: ops.length }));
      onError(`${ops[done].summary}: ${errorText(caught)}`);
    } finally {
      setApplied((value) => value + 1);
      setBusy(false);
    }
  }

  const isAdministrator = user.roles.includes('admin');
  const pending = stagedCount(staged);
  const emailChanged = email !== user.email ? 1 : 0;
  useUnsavedChanges(leaving ? 0 : pending + emailChanged);
  useEffect(() => {
    if (!draftSource) return undefined;
    draftSource.current = () => {
      if (emailChanged === 0 && pending === 0) return null;
      flushSync(() => setLeaving(true));

      return { userId: user.id, email, groups: staged.groups, clients: staged.clients };
    };

    return () => { draftSource.current = null; };
  }, [draftSource, email, emailChanged, pending, staged, user.id]);
  const ids = (id: PersonTab) => tabIds(key, id);

  return (
    <article aria-labelledby={`${key}-name`} className="border-border bg-card space-y-5 rounded-xl border p-5" data-test="admin-person-detail">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <Button type="button" variant="link" className="text-ui-title mb-2 h-auto p-0 lg:hidden" onClick={onBack}>
            <ArrowLeft className="rtl:rotate-180" aria-hidden="true" /> {t('Back to people')}
          </Button>
          <h2 id={`${key}-name`} ref={heading} tabIndex={-1} className="truncate text-xl font-semibold outline-none">{user.name}</h2>
          <p className="text-muted-foreground truncate text-sm">
            {user.email}
            {' · '}
            <span data-test="admin-user-email-verified">{user.email_verified ? t('Confirmed') : t('Not confirmed')}</span>
          </p>
          <p className="text-muted-foreground mt-1 text-xs">
            {tx('Subject :subject', { subject: <span className="font-mono">{user.subject}</span> })}
            {' · '}
            {user.last_login_date ? t('Last sign-in :date', { date: formatDateTime(user.last_login_date) }) : t('No recorded sign-in')}
          </p>
        </div>
        <StatusPill user={user} />
      </div>

      {user.merged_into ? (
        <p className="border-border rounded-md border p-3 text-sm" data-test="admin-user-merged">
          {t('This account was merged into :name (:email). It stays only so its address and subject are never given to anyone else. Manage the account that was kept.', { name: user.merged_into.name, email: user.merged_into.email })}
        </p>
      ) : <>
      <Tabs label={user.name} idPrefix={key} items={TABS.map((item) => item.id === 'access' && pending > 0 ? { ...item, label: t('Access (:count)', { count: pending }) } : item)}
        value={tab} onChange={onTab} />

      <div role="tabpanel" id={ids('access').panel} aria-labelledby={ids('access').tab} hidden={tab !== 'access'} className="space-y-5">
        <Section id={`${key}-groups`} title={t('Groups')} description={t("Groups are the usual way to give access: an application's access list allows or denies a group, and that applies to every member. Default groups take in every new account.")}>
          {groups.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t('No groups exist.')}</p>
          ) : (
            <ul className="grid gap-1 sm:grid-cols-2">
              {groups.map((group) => {
                const saved = user.group_ids.includes(group.id);
                const member = group.id in staged.groups ? staged.groups[group.id] : saved;
                const optedOut = user.opted_out_group_ids.includes(group.id);
                const through = user.inherited_group_ids.includes(group.id)
                  ? joinedThrough(groups, user.group_ids, group.id).flatMap((id) => groups.find((candidate) => candidate.id === id)?.name ?? [])
                  : [];

                return (
                  <li key={group.id}>
                    <label className="ui-pick flex items-start gap-2 rounded-md p-2 text-sm">
                      <input type="checkbox" className="mt-0.5" checked={member} disabled={busy}
                        onChange={() => setStaged((current) => ({ ...current, groups: toggle(current.groups, group.id, saved) }))} />
                      <span>
                        {group.name}
                        {group.auto_join ? <span className="text-muted-foreground"> · {t('default')}</span> : null}
                        {group.id in staged.groups ? <Unsaved /> : null}
                        {optedOut && !member ? <span className="text-muted-foreground block text-xs">{t('Taken out of this default group')}</span> : null}
                        {through.length > 0 ? <span className="text-muted-foreground block text-xs" data-test="admin-person-group-through">{t('Member through :groups', { groups: formatList(through) })}</span> : null}
                      </span>
                    </label>
                  </li>
                );
              })}
            </ul>
          )}
        </Section>

        <Section
          id={`${key}-access`}
          title={t('Applications')}
          description={t('What this person can sign in to, and the access list entry that decides it. Choose an application to change its access list.')}
        >
          <PersonApplications user={user} onError={onError}
            revision={[user.status, user.roles.join(','), user.client_ids.join(','), user.group_ids.join(','), applied].join('|')} />
        </Section>

        <Section id={`${key}-api-access`} title={t('API access')} description={t('Agents this person connected and personal tokens they created. They can be revoked there.')}>
          <a className="text-sm underline" href={appPath(`/admin/users/${user.id}/api-access`)}>{t('See connections and tokens')}</a>
        </Section>

        {unregistered.length > 0 ? (
          <Section
            id={`${key}-applications`}
            title={t('Other OAuth clients')}
            description={t('Clients that belong to no registered application have no access list: a checked box is a grant for this person alone. Register the application to manage it with groups.')}
          >
            <ul className="grid gap-1 sm:grid-cols-2">
              {unregistered.map((client) => {
                const saved = user.client_ids.includes(client.id);
                const granted = client.id in staged.clients ? staged.clients[client.id] : saved;

                return (
                  <li key={client.id}>
                    <label className="ui-pick flex items-start gap-2 rounded-md p-2 text-sm">
                      <input type="checkbox" className="mt-0.5" checked={granted} disabled={busy}
                        onChange={() => setStaged((current) => ({ ...current, clients: toggle(current.clients, client.id, saved) }))} />
                      <span>{client.name}{client.id in staged.clients ? <Unsaved /> : null}</span>
                    </label>
                  </li>
                );
              })}
            </ul>
          </Section>
        ) : null}

        <UnsavedBar count={pending} busy={busy} onDiscard={() => setStaged(NOTHING_STAGED)} onApply={() => void apply()} />
      </div>

      <div role="tabpanel" id={ids('profile').panel} aria-labelledby={ids('profile').tab} hidden={tab !== 'profile'} className="space-y-5">
        <Section id={`${key}-profile`} title={t('Profile')} description={t('The name shown in the identity directory. Applications may use their own nickname.')}>
          <form className="grid gap-2 sm:grid-cols-[1fr_auto]" onSubmit={(event) => void updateName(event)}>
            <div className="space-y-1">
              <Label htmlFor={`${key}-name-input`}>{t('Provider display name')}</Label>
              <Input id={`${key}-name-input`} value={name} maxLength={255} onChange={(event) => setName(event.target.value)} required />
            </div>
            <Button className="self-end" type="submit" variant="outline" disabled={busy || name.trim() === '' || name === user.name}>{t('Save name')}</Button>
          </form>
          <form className="grid gap-2 sm:grid-cols-[1fr_auto]" onSubmit={(event) => void updateEmail(event)}>
            <div className="space-y-1">
              <Label htmlFor={`${key}-email-input`}>{t('Email address')}</Label>
              <Input id={`${key}-email-input`} type="email" value={email} onChange={(event) => setEmail(event.target.value)} required />
            </div>
            <Button className="self-end" type="submit" variant="outline" disabled={busy || email === user.email}>{t('Save email')}</Button>
          </form>
          {user.email_bounced_at ? (
            <p className="border-destructive bg-destructive/10 text-destructive rounded-md border p-3 text-xs" data-test="admin-user-email-bounced">
              {t('Mail to this address bounced on :date.', { date: formatDateTime(user.email_bounced_at) })}
              {user.email_bounce_reason ? <>{' '}{tx('The mail service said: :reason', { reason: <span dir="auto">{user.email_bounce_reason}</span> })}</> : null}
              {' '}{t('Check the address with :name and correct it above. This clears when the address changes, when they confirm it, or when a later email to it is delivered.', { name: user.name })}
            </p>
          ) : null}
          <div className="flex flex-wrap items-center gap-2" data-test="admin-user-email-confirmation">
            <p className="text-muted-foreground flex-1 basis-72 text-xs">
              {user.email_verified
                ? t('This address is confirmed. Changing it clears the confirmation and signs them out everywhere.')
                : t('Not confirmed yet. Applications that need a confirmed address turn :name away until they open the link mailed to it, or you mark it confirmed.', { name: user.name })}
            </p>
            {user.email_verified ? (
              <Button type="button" variant="outline" disabled={busy} data-test="admin-user-require-email-confirmation"
                onClick={() => confirmThen(
                  {
                    title: t('Ask :name to confirm :email again?', { name: user.name, email: user.email }),
                    description: t('Applications that need a confirmed address turn them away at their next sign-in there until they confirm it. They stay signed in, and links already mailed stop working. Email them a new link next.'),
                    confirmLabel: t('Require confirmation'),
                  },
                  () => setEmailConfirmed(false),
                  t(':email needs confirmation again. Email a confirmation link when you are ready.', { email: user.email }),
                )}>
                {t('Require confirmation again')}
              </Button>
            ) : (
              <>
                <Button type="button" variant="outline" disabled={busy || user.status !== 'active'} data-test="admin-user-send-email-proof"
                  onClick={() => void run(() => fetchWrapper.post(appPath(`/api/admin/users/${user.id}/email-proof`), {}), t('A confirmation link was emailed to :email.', { email: user.email }))}>
                  {t('Email a confirmation link')}
                </Button>
                <Button type="button" variant="outline" disabled={busy} data-test="admin-user-confirm-email"
                  onClick={() => confirmThen(
                    {
                      title: t('Mark :email as confirmed?', { email: user.email }),
                      description: t('Do this only if you know the mailbox belongs to :name. Applications trust a confirmed address: they can give this account invitations and records that belong to it.', { name: user.name }),
                      confirmLabel: t('Mark confirmed'),
                    },
                    () => setEmailConfirmed(true),
                    t(':email was marked as confirmed.', { email: user.email }),
                  )}>
                  {t('Mark as confirmed')}
                </Button>
              </>
            )}
          </div>
        </Section>
      </div>

      <div role="tabpanel" id={ids('sign-in').panel} aria-labelledby={ids('sign-in').tab} hidden={tab !== 'sign-in'} className="space-y-5">
        {tab === 'sign-in' && (
          <Section id={`${key}-identity`} title={t('Linked identity')}>
            <PersonFederation key={user.id} user={user} busy={busy} confirmThen={confirmThen} />
          </Section>
        )}
        <Section
          id={`${key}-recovery`}
          title={t('Getting back in')}
          description={`${user.passkey_count === 0 ? t('No passkeys.') : tn(user.passkey_count, ':count passkey.|:count passkeys.')} ${t("Removing passkeys needs a recent sign-in and ends this person's sessions everywhere.")}`}
        >
          <div className="flex flex-wrap gap-2" data-test="admin-user-sign-in-methods">
            <Button type="button" variant="outline" disabled={busy || user.passkey_count === 0} data-test="admin-user-remove-passkeys"
              onClick={() => confirmThen(
                {
                  title: tn(user.passkey_count, 'Remove the passkey of :name?|Remove all :count passkeys of :name?', { name: user.name }),
                  description: t('Their sessions in every application end. Make sure they can sign in again with another allowed method.'),
                  confirmLabel: t('Remove passkeys'),
                  destructive: true,
                },
                () => fetchWrapper.delete(appPath(`/api/admin/users/${user.id}/passkeys`), { expected_revision: user.administration_revision }),
                t('The passkeys of :name were removed and existing sessions and tokens were revoked.', { name: user.name }),
              )}>
              {t('Remove passkeys')}
            </Button>
            {user.requires_upstream ? (
              <p className="text-muted-foreground self-center text-xs">{t('Upstream sign-in is required. Local password resets are unavailable.')}</p>
            ) : passwordResetAvailable ? (
              <Button type="button" variant="outline" disabled={busy || user.status !== 'active'} data-test="admin-user-send-recovery"
                onClick={() => void run(() => fetchWrapper.post(appPath(`/api/admin/users/${user.id}/recovery`), {}), t('A password reset link was emailed to :email.', { email: user.email }))}>
                {t('Email a password reset link')}
              </Button>
            ) : (
              <p className="text-muted-foreground self-center text-xs">{t('Self-service password reset is off here, so set a temporary password below instead.')}</p>
            )}
          </div>
          {!user.requires_upstream && (
            <form className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]" onSubmit={(event) => void resetPassword(event)}>
              <div className="space-y-1">
                <Label htmlFor={`${key}-password`}>{t('New password')}</Label>
                <Input id={`${key}-password`} type="password" autoComplete="new-password" minLength={passwordMinLength} value={password}
                  onChange={(event) => setPassword(event.target.value)} required />
              </div>
              <div className="space-y-1">
                <Label htmlFor={`${key}-password-confirmation`}>{t('Confirm password')}</Label>
                <Input id={`${key}-password-confirmation`} type="password" autoComplete="new-password" minLength={passwordMinLength} value={passwordConfirmation}
                  onChange={(event) => setPasswordConfirmation(event.target.value)} required />
              </div>
              <Button className="self-end" type="submit" variant="outline" disabled={busy || password.length < passwordMinLength}>{t('Set password')}</Button>
            </form>
          )}
        </Section>
      </div>

      <div role="tabpanel" id={ids('administration').panel} aria-labelledby={ids('administration').tab} hidden={tab !== 'administration'} className="space-y-5">
        <ImpersonationPanel user={user} busy={busy} run={run} />

        <Section id={`${key}-administrator`} title={t('Provider administrator')} description={t('Controls people, credentials, groups and access lists in this provider. What someone may do inside an application is set by that application.')}>
          <Button type="button" variant="outline" disabled={busy || (!isAdministrator && user.status !== 'active')}
            onClick={() => confirmThen(
              {
                title: isAdministrator
                  ? t('Remove provider administrator authority from :name?', { name: user.name })
                  : t('Grant provider administrator authority to :name?', { name: user.name }),
                description: t('This controls this identity directory and credentials; application permissions stay separate. Their existing sessions will end.'),
                confirmLabel: isAdministrator ? t('Remove administrator') : t('Grant administrator'),
                destructive: isAdministrator,
              },
              () => fetchWrapper.put(appPath(`/api/admin/users/${user.id}/provider-administrator`), {
                administrator: !isAdministrator,
                expected_revision: user.administration_revision,
              }),
              isAdministrator
                ? t(':name is no longer a provider administrator.', { name: user.name })
                : t(':name is now a provider administrator.', { name: user.name }),
            )}>
            {isAdministrator ? t('Remove provider administrator') : t('Grant provider administrator')}
          </Button>
        </Section>

        {(isAdministrator || user.emergency_access) && (
          <Section id={`${key}-emergency`} title={t('Emergency access')}>
            <EmergencyDesignation user={user} busy={busy} confirmThen={confirmThen} />
          </Section>
        )}

        {tab === 'administration' && (
          <Section id={`${key}-merges`} title={t('Merge accounts')} description={t('For one person who ended up with two accounts. This account is kept.')}>
            <PersonMerges key={user.id} user={user} busy={busy} confirmThen={confirmThen} />
          </Section>
        )}

        <Section id={`${key}-account`} title={t('Account')} description={t('Deactivating the account stops sign-in and revokes sessions and tokens. Deleting it removes the account; connected applications reconcile their own records.')}>
          <div className="flex flex-wrap gap-2">
            {user.status === 'active' ? (
              <Button type="button" variant="outline" disabled={busy}
                onClick={() => confirmThen(
                  {
                    title: t('Deactivate the account of :name?', { name: user.name }),
                    description: t('They cannot sign in, and their sessions and tokens in every application are revoked now. You can reactivate the account later.'),
                    confirmLabel: t('Deactivate account'),
                    destructive: true,
                  },
                  () => fetchWrapper.post(appPath(`/api/admin/users/${user.id}/disable`), { expected_revision: user.administration_revision }),
                  t('The account of :name was deactivated and existing sessions and tokens were revoked.', { name: user.name }),
                )}>
                {t('Deactivate account')}
              </Button>
            ) : (
              <Button type="button" variant="outline" disabled={busy}
                onClick={() => void run(() => fetchWrapper.post(appPath(`/api/admin/users/${user.id}/enable`), {}), t('The account of :name was reactivated.', { name: user.name }))}>
                {t('Reactivate account')}
              </Button>
            )}
            <Button type="button" variant="destructive" disabled={busy}
              onClick={() => confirmThen(
                {
                  title: t('Delete the account of :name?', { name: user.name }),
                  description: t('Sign-in and tokens stop immediately. Connected applications reconcile independently, and the provider record is retained temporarily. This cannot be undone from this screen.'),
                  confirmLabel: t('Delete account'),
                  destructive: true,
                },
                () => fetchWrapper.delete(appPath(`/api/admin/users/${user.id}`), { expected_revision: user.administration_revision }),
                t('The account of :name was deleted at the provider and queued for application reconciliation.', { name: user.name }),
              )}>
              {t('Delete account')}
            </Button>
          </div>
        </Section>
      </div>
      </>}
    </article>
  );
}
