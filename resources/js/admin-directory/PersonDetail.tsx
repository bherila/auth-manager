import { FormEvent, ReactNode, useEffect, useRef, useState } from 'react';

import { type ConfirmOptions, useConfirm } from '@/components/confirm-dialog';
import { TabList, tabIds } from '@/components/tab-list';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { UnsavedBar } from '@/components/unsaved-bar';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';

import { joinedThrough } from './group-nesting';
import { ImpersonationPanel } from './ImpersonationPanel';
import { type OwnChange, PersonApplications } from './PersonApplications';
import { StatusPill } from './StatusPill';
import type { AccessGroup, DirectoryUser, OAuthClient, Outcome } from './types';
import { errorText, passwordMinLength } from './types';

export type PersonTab = 'access' | 'profile' | 'sign-in' | 'administration';

const TABS: { id: PersonTab; label: string }[] = [
  { id: 'access', label: 'Access' },
  { id: 'profile', label: 'Profile' },
  { id: 'sign-in', label: 'Sign-in' },
  { id: 'administration', label: 'Administration' },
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
}

/** One staged access change, as Apply carries it out. */
interface StagedOperation {
  /** What Apply does, in the confirmation and the result message. */
  summary: string;
  /** Whether it can take access away, so Apply asks first. */
  removes: boolean;
  perform: () => Promise<unknown>;
  /** Drops it from the staged changes once it is saved. */
  unstage: () => void;
}

function without<K extends string | number, V>(record: Record<K, V>, id: K): Record<K, V> {
  const next = { ...record };
  delete next[id];

  return next;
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
  return <span className="text-primary ml-1 text-[11px] font-medium">Unsaved</span>;
}

/**
 * Everything about one person, split into tabs. Access changes (groups, their own entries,
 * grants on unregistered clients) are staged and saved together with Apply; buttons that name an
 * action, such as Set password or Delete account, act at once after any confirmation.
 */
export function PersonDetail({ user, clients, groups, passwordResetAvailable, tab, onTab, onBack, onChanged, onError }: PersonDetailProps) {
  const [name, setName] = useState(user.name);
  const [email, setEmail] = useState(user.email);
  const [password, setPassword] = useState('');
  const [passwordConfirmation, setPasswordConfirmation] = useState('');
  const [busy, setBusy] = useState(false);
  /** Group id → whether they should be a direct member. */
  const [stagedGroups, setStagedGroups] = useState<Record<number, boolean>>({});
  /** Application key → their own entry as it should be. */
  const [stagedOwn, setStagedOwn] = useState<Record<string, OwnChange>>({});
  /** Client id → whether they should hold a grant. */
  const [stagedClients, setStagedClients] = useState<Record<string, boolean>>({});
  const [applied, setApplied] = useState(0);
  const confirm = useConfirm();
  const unregistered = clients.filter((client) => client.application_key === null);
  const heading = useRef<HTMLHeadingElement>(null);
  const key = `person-${user.id}`;

  useEffect(() => setName(user.name), [user.name]);
  useEffect(() => setEmail(user.email), [user.email]);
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

  async function updateName(event: FormEvent): Promise<void> {
    event.preventDefault();
    await run(() => fetchWrapper.patch(appPath(`/api/admin/users/${user.id}/name`), { name }), 'Provider display name was updated.');
  }

  async function updateEmail(event: FormEvent): Promise<void> {
    event.preventDefault();
    await run(() => fetchWrapper.patch(appPath(`/api/admin/users/${user.id}/email`), { email }), `${user.name}'s email address was updated.`);
  }

  async function resetPassword(event: FormEvent): Promise<void> {
    event.preventDefault();
    await run(
      () => fetchWrapper.put(appPath(`/api/admin/users/${user.id}/password`), { password, password_confirmation: passwordConfirmation }),
      `${user.name}'s password was reset and existing sessions and tokens were revoked.`,
    );
    setPassword('');
    setPasswordConfirmation('');
  }

  function toggle<K extends string | number>(staged: Record<K, boolean>, id: K, saved: boolean): Record<K, boolean> {
    const target = !(id in staged ? staged[id] : saved);

    return target === saved ? without(staged, id) : { ...staged, [id]: target };
  }

  function stageOwn(change: OwnChange): void {
    setStagedOwn((current) => (change.to === change.from ? without(current, change.key) : { ...current, [change.key]: change }));
  }

  function operations(): StagedOperation[] {
    const ops: StagedOperation[] = [];
    for (const [id, member] of Object.entries(stagedGroups)) {
      const group = groups.find((candidate) => candidate.id === Number(id));
      if (group === undefined) continue;
      ops.push({
        summary: member ? `Join ${group.name}` : `Leave ${group.name}${group.auto_join ? ' (a default group: they are not added back automatically)' : ''}`,
        removes: !member,
        perform: () => member
          ? fetchWrapper.put(appPath(`/api/admin/groups/${group.id}/members/${user.id}`), {})
          : fetchWrapper.delete(appPath(`/api/admin/groups/${group.id}/members/${user.id}`), {}),
        unstage: () => setStagedGroups((current) => without(current, group.id)),
      });
    }
    for (const change of Object.values(stagedOwn)) {
      const base = appPath(`/api/admin/applications/${encodeURIComponent(change.key)}/access/entries`);
      ops.push({
        summary: change.to === null
          ? `${change.name}: remove their own entry (groups and built-in entries still apply)`
          : `${change.name}: ${change.to === 'allow' ? 'allow' : 'deny'} them by their own entry${change.to === 'deny' ? ', which wins over every allow' : ''}`,
        removes: change.to !== 'allow',
        perform: () => change.to === null
          ? fetchWrapper.delete(`${base}/${change.entryId}`, {})
          : fetchWrapper.put(base, { principal: 'person', subject: user.id, effect: change.to }),
        unstage: () => setStagedOwn((current) => without(current, change.key)),
      });
    }
    for (const [id, granted] of Object.entries(stagedClients)) {
      const client = unregistered.find((candidate) => candidate.id === id);
      if (client === undefined) continue;
      ops.push({
        summary: `${client.name}: ${granted ? 'grant' : 'take away'}`,
        removes: !granted,
        perform: () => granted
          ? fetchWrapper.put(appPath(`/api/admin/users/${user.id}/clients/${client.id}`), {})
          : fetchWrapper.delete(appPath(`/api/admin/users/${user.id}/clients/${client.id}`), {}),
        unstage: () => setStagedClients((current) => without(current, client.id)),
      });
    }

    // Additions first, so a person moving from one group to another is never briefly without access.
    return [...ops.filter((op) => !op.removes), ...ops.filter((op) => op.removes)];
  }

  function discard(): void {
    setStagedGroups({});
    setStagedOwn({});
    setStagedClients({});
  }

  async function apply(): Promise<void> {
    const ops = operations();
    if (ops.length === 0) return;
    if (ops.some((op) => op.removes) && !(await confirm({
      title: `Apply ${ops.length} change${ops.length === 1 ? '' : 's'} to ${user.name}'s access?`,
      description: 'Where a change takes access away, they are signed out of that application and their tokens for it are revoked.',
      details: ops.map((op) => op.summary),
      confirmLabel: 'Apply',
      destructive: true,
    }))) return;

    setBusy(true);
    let done = 0;
    try {
      for (const op of ops) {
        await op.perform();
        op.unstage();
        done++;
      }
      await onChanged(`${done} change${done === 1 ? '' : 's'} to ${user.name}'s access ${done === 1 ? 'was' : 'were'} applied.`);
    } catch (caught) {
      // What went through is saved and unstaged; the rest stays staged for another try.
      await onChanged(`${done} of ${ops.length} changes were applied.`);
      onError(`${ops[done].summary}: ${errorText(caught)}`);
    } finally {
      setApplied((value) => value + 1);
      setBusy(false);
    }
  }

  const isAdministrator = user.roles.includes('admin');
  const pending = Object.keys(stagedGroups).length + Object.keys(stagedOwn).length + Object.keys(stagedClients).length;
  const ids = (id: PersonTab) => tabIds(key, id);

  return (
    <article aria-labelledby={`${key}-name`} className="space-y-5" data-test="admin-person-detail">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <Button type="button" variant="link" className="mb-2 h-auto p-0 lg:hidden" onClick={onBack}>
            ← Back to people
          </Button>
          <h2 id={`${key}-name`} ref={heading} tabIndex={-1} className="truncate text-xl font-semibold outline-none">{user.name}</h2>
          <p className="text-muted-foreground truncate text-sm">
            {user.email}
            {' · '}
            <span data-test="admin-user-email-verified">{user.email_verified ? 'Confirmed' : 'Not confirmed'}</span>
          </p>
          <p className="text-muted-foreground mt-1 text-xs">
            Subject <span className="font-mono">{user.subject}</span>
            {' · '}
            {user.last_login_date ? `Last sign-in ${new Date(user.last_login_date).toLocaleString()}` : 'No recorded sign-in'}
          </p>
        </div>
        <StatusPill user={user} />
      </div>

      <TabList label={`${user.name}`} idPrefix={key} items={TABS.map((item) => item.id === 'access' && pending > 0 ? { ...item, label: `Access (${pending})` } : item)}
        value={tab} onChange={onTab} />

      <div role="tabpanel" id={ids('access').panel} aria-labelledby={ids('access').tab} hidden={tab !== 'access'} className="space-y-5">
        <Section id={`${key}-groups`} title="Groups" description="Groups are the usual way to give access: an application's access list allows or denies a group, and that applies to every member. Default groups take in every new account.">
          {groups.length === 0 ? (
            <p className="text-muted-foreground text-sm">No groups exist.</p>
          ) : (
            <ul className="grid gap-1 sm:grid-cols-2">
              {groups.map((group) => {
                const saved = user.group_ids.includes(group.id);
                const member = group.id in stagedGroups ? stagedGroups[group.id] : saved;
                const optedOut = user.opted_out_group_ids.includes(group.id);
                const through = user.inherited_group_ids.includes(group.id)
                  ? joinedThrough(groups, user.group_ids, group.id).map((id) => groups.find((candidate) => candidate.id === id)?.name).filter(Boolean)
                  : [];

                return (
                  <li key={group.id}>
                    <label className="hover:bg-accent flex items-start gap-2 rounded-md p-2 text-sm">
                      <input type="checkbox" className="mt-0.5" checked={member} disabled={busy}
                        onChange={() => setStagedGroups((current) => toggle(current, group.id, saved))} />
                      <span>
                        {group.name}
                        {group.auto_join ? <span className="text-muted-foreground"> · default</span> : null}
                        {group.id in stagedGroups ? <Unsaved /> : null}
                        {optedOut && !member ? <span className="text-muted-foreground block text-xs">Taken out of this default group</span> : null}
                        {through.length > 0 ? <span className="text-muted-foreground block text-xs" data-test="admin-person-group-through">Member through {through.join(', ')}</span> : null}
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
          title="Applications"
          description="What this person can sign in to, and what decides it. Their own entry is an exception for them alone; groups and built-in entries are changed on each application's access list."
        >
          <PersonApplications user={user} busy={busy} staged={stagedOwn} onStage={stageOwn} onError={onError}
            revision={[user.status, user.roles.join(','), user.client_ids.join(','), user.group_ids.join(','), applied].join('|')} />
        </Section>

        {unregistered.length > 0 ? (
          <Section
            id={`${key}-applications`}
            title="Other OAuth clients"
            description="Clients that belong to no registered application have no access list: a checked box is a grant for this person alone. Register the application to manage it with groups."
          >
            <ul className="grid gap-1 sm:grid-cols-2">
              {unregistered.map((client) => {
                const saved = user.client_ids.includes(client.id);
                const granted = client.id in stagedClients ? stagedClients[client.id] : saved;

                return (
                  <li key={client.id}>
                    <label className="hover:bg-accent flex items-start gap-2 rounded-md p-2 text-sm">
                      <input type="checkbox" className="mt-0.5" checked={granted} disabled={busy}
                        onChange={() => setStagedClients((current) => toggle(current, client.id, saved))} />
                      <span>{client.name}{client.id in stagedClients ? <Unsaved /> : null}</span>
                    </label>
                  </li>
                );
              })}
            </ul>
          </Section>
        ) : null}

        <UnsavedBar count={pending} busy={busy} onDiscard={discard} onApply={() => void apply()} />
      </div>

      <div role="tabpanel" id={ids('profile').panel} aria-labelledby={ids('profile').tab} hidden={tab !== 'profile'} className="space-y-5">
        <Section id={`${key}-profile`} title="Profile" description="The name shown in the identity directory. Applications may use their own nickname.">
          <form className="grid gap-2 sm:grid-cols-[1fr_auto]" onSubmit={(event) => void updateName(event)}>
            <div className="space-y-1">
              <Label htmlFor={`${key}-name-input`}>Provider display name</Label>
              <Input id={`${key}-name-input`} value={name} maxLength={255} onChange={(event) => setName(event.target.value)} required />
            </div>
            <Button className="self-end" type="submit" variant="outline" disabled={busy || name.trim() === '' || name === user.name}>Save name</Button>
          </form>
          <form className="grid gap-2 sm:grid-cols-[1fr_auto]" onSubmit={(event) => void updateEmail(event)}>
            <div className="space-y-1">
              <Label htmlFor={`${key}-email-input`}>Email address</Label>
              <Input id={`${key}-email-input`} type="email" value={email} onChange={(event) => setEmail(event.target.value)} required />
            </div>
            <Button className="self-end" type="submit" variant="outline" disabled={busy || email === user.email}>Save email</Button>
          </form>
          {user.email_bounced_at ? (
            <p className="border-destructive bg-destructive/10 text-destructive rounded-md border p-3 text-xs" data-test="admin-user-email-bounced">
              Mail to this address bounced on {new Date(user.email_bounced_at).toLocaleString()}
              {user.email_bounce_reason ? <>: <span dir="auto">{user.email_bounce_reason}</span></> : null}.
              {' '}Check the address with {user.name} and correct it above. This clears when the address changes, when they confirm it, or when a later email to it is delivered.
            </p>
          ) : null}
          {user.email_verified ? (
            <p className="text-muted-foreground text-xs">{user.name} confirmed they receive mail at this address. Changing it clears the confirmation.</p>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <p className="text-muted-foreground flex-1 text-xs">
                Not confirmed yet. Applications that need a confirmed address turn {user.name} away until they open the link mailed to it.
              </p>
              <Button type="button" variant="outline" disabled={busy || user.status !== 'active'} data-test="admin-user-send-email-proof"
                onClick={() => void run(() => fetchWrapper.post(appPath(`/api/admin/users/${user.id}/email-proof`), {}), `A confirmation link was emailed to ${user.email}.`)}>
                Email a confirmation link
              </Button>
            </div>
          )}
        </Section>
      </div>

      <div role="tabpanel" id={ids('sign-in').panel} aria-labelledby={ids('sign-in').tab} hidden={tab !== 'sign-in'} className="space-y-5">
        <Section
          id={`${key}-recovery`}
          title="Getting back in"
          description={`${user.passkey_count === 0 ? 'No passkeys' : `${user.passkey_count} ${user.passkey_count === 1 ? 'passkey' : 'passkeys'}`}. Removing passkeys needs a credential confirmed in the last five minutes and ends this person's sessions everywhere.`}
        >
          <div className="flex flex-wrap gap-2" data-test="admin-user-sign-in-methods">
            <Button type="button" variant="outline" disabled={busy || user.passkey_count === 0} data-test="admin-user-remove-passkeys"
              onClick={() => confirmThen(
                {
                  title: `Remove all ${user.passkey_count} of ${user.name}'s passkeys?`,
                  description: 'Their sessions in every application end, and they sign in next with their password or a recovery link.',
                  confirmLabel: 'Remove passkeys',
                  destructive: true,
                },
                () => fetchWrapper.delete(appPath(`/api/admin/users/${user.id}/passkeys`), { expected_revision: user.administration_revision }),
                `${user.name}'s passkeys were removed and existing sessions and tokens were revoked.`,
              )}>
              Remove passkeys
            </Button>
            {passwordResetAvailable ? (
              <Button type="button" variant="outline" disabled={busy || user.status !== 'active'} data-test="admin-user-send-recovery"
                onClick={() => void run(() => fetchWrapper.post(appPath(`/api/admin/users/${user.id}/recovery`), {}), `A password reset link was emailed to ${user.email}.`)}>
                Email a password reset link
              </Button>
            ) : (
              <p className="text-muted-foreground self-center text-xs">Self-service password reset is off here, so set a temporary password below instead.</p>
            )}
          </div>
          <form className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]" onSubmit={(event) => void resetPassword(event)}>
            <div className="space-y-1">
              <Label htmlFor={`${key}-password`}>New password</Label>
              <Input id={`${key}-password`} type="password" autoComplete="new-password" minLength={passwordMinLength} value={password}
                onChange={(event) => setPassword(event.target.value)} required />
            </div>
            <div className="space-y-1">
              <Label htmlFor={`${key}-password-confirmation`}>Confirm password</Label>
              <Input id={`${key}-password-confirmation`} type="password" autoComplete="new-password" minLength={passwordMinLength} value={passwordConfirmation}
                onChange={(event) => setPasswordConfirmation(event.target.value)} required />
            </div>
            <Button className="self-end" type="submit" variant="outline" disabled={busy || password.length < passwordMinLength}>Set password</Button>
          </form>
        </Section>
      </div>

      <div role="tabpanel" id={ids('administration').panel} aria-labelledby={ids('administration').tab} hidden={tab !== 'administration'} className="space-y-5">
        <ImpersonationPanel user={user} busy={busy} run={run} />

        <Section id={`${key}-administrator`} title="Provider administrator" description="Controls people, credentials, groups and access lists in this provider. What someone may do inside an application is set by that application.">
          <Button type="button" variant="outline" disabled={busy || (!isAdministrator && user.status !== 'active')}
            onClick={() => confirmThen(
              {
                title: `${isAdministrator ? 'Remove' : 'Grant'} provider administrator authority ${isAdministrator ? 'from' : 'for'} ${user.name}?`,
                description: 'This controls this identity directory and credentials; application permissions stay separate. Their existing sessions will end.',
                confirmLabel: isAdministrator ? 'Remove administrator' : 'Grant administrator',
                destructive: isAdministrator,
              },
              () => fetchWrapper.put(appPath(`/api/admin/users/${user.id}/provider-administrator`), {
                administrator: !isAdministrator,
                expected_revision: user.administration_revision,
              }),
              `${user.name}'s provider administrator authority was ${isAdministrator ? 'removed' : 'granted'}.`,
            )}>
            {isAdministrator ? 'Remove provider administrator' : 'Grant provider administrator'}
          </Button>
        </Section>

        <Section id={`${key}-account`} title="Account" description="Deactivating the account stops sign-in and revokes sessions and tokens. Deleting it removes the account; connected applications reconcile their own records.">
          <div className="flex flex-wrap gap-2">
            {user.status === 'active' ? (
              <Button type="button" variant="outline" disabled={busy}
                onClick={() => confirmThen(
                  {
                    title: `Deactivate ${user.name}'s account?`,
                    description: 'They cannot sign in, and their sessions and tokens in every application are revoked now. You can reactivate the account later.',
                    confirmLabel: 'Deactivate account',
                    destructive: true,
                  },
                  () => fetchWrapper.post(appPath(`/api/admin/users/${user.id}/disable`), { expected_revision: user.administration_revision }),
                  `${user.name}'s account was deactivated and existing sessions and tokens were revoked.`,
                )}>
                Deactivate account
              </Button>
            ) : (
              <Button type="button" variant="outline" disabled={busy}
                onClick={() => void run(() => fetchWrapper.post(appPath(`/api/admin/users/${user.id}/enable`), {}), `${user.name}'s account was reactivated.`)}>
                Reactivate account
              </Button>
            )}
            <Button type="button" variant="destructive" disabled={busy}
              onClick={() => confirmThen(
                {
                  title: `Delete ${user.name}'s account?`,
                  description: 'Sign-in and tokens stop immediately. Connected applications reconcile independently, and the provider record is retained temporarily. This cannot be undone from this screen.',
                  confirmLabel: 'Delete account',
                  destructive: true,
                },
                () => fetchWrapper.delete(appPath(`/api/admin/users/${user.id}`), { expected_revision: user.administration_revision }),
                `${user.name}'s account was deleted at the provider and queued for application reconciliation.`,
              )}>
              Delete account
            </Button>
          </div>
        </Section>
      </div>
    </article>
  );
}
