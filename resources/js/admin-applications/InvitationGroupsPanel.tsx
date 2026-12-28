import { useEffect, useRef, useState } from 'react';

import type { AccessGroup } from '@/admin-directory/types';
import { errorText } from '@/admin-directory/types';
import { Button } from '@/components/ui/button';
import { fetchWrapper } from '@/fetchWrapper';
import { formatDate, t } from '@/lib/i18n';

interface Invitation {
  id: number;
  email: string;
  /** Who sent it: a person here, someone's invite code, or the application itself. */
  source: 'person' | 'code' | 'application';
  inviter: string | null;
}

interface PendingInvitation extends Invitation {
  expires_at: string;
  revision: string;
  group_ids: number[];
  /** Whoever chose the groups can no longer give them. */
  groups_lapsed: boolean;
}

interface AcceptedInvitation extends Invitation {
  accepted_at: string;
  /** `reason` says why they are not in the group; null when they are. */
  groups: { id: number; name: string | null; reason: string | null }[];
}

interface InvitationsResponse {
  pending: PendingInvitation[];
  accepted: AcceptedInvitation[];
}

interface InvitationGroupsPanelProps {
  /** The application's access API. */
  base: string;
  groups: AccessGroup[];
  onChanged: (message: string) => Promise<void>;
  onError: (message: string) => void;
}

function sentBy(invitation: Invitation): string {
  if (invitation.source === 'application') return t('Sent by the application');
  if (invitation.source === 'code') return t('Asked for with an invite code');

  return invitation.inviter === null ? t('Sent by a former manager') : t('Sent by :name', { name: invitation.inviter });
}

/** The access groups people join when they accept an invitation to this application, whoever sent it. */
export function InvitationGroupsPanel({ base, groups, onChanged, onError }: InvitationGroupsPanelProps) {
  const [list, setList] = useState<InvitationsResponse | null>(null);
  const [editing, setEditing] = useState<{ id: number; revision: string; chosen: number[] } | null>(null);
  const [saving, setSaving] = useState(false);
  const onErrorRef = useRef(onError);
  onErrorRef.current = onError;

  useEffect(() => {
    let current = true;
    void fetchWrapper.get(`${base}/invitations`)
      .then((response) => { if (current) setList(response as InvitationsResponse); })
      .catch((caught) => { if (current) onErrorRef.current(errorText(caught)); });

    return () => { current = false; };
  }, [base]);

  async function save(): Promise<void> {
    if (editing === null) return;
    setSaving(true);
    try {
      setList(await fetchWrapper.put(`${base}/invitations/${editing.id}/groups`, { groups: editing.chosen, revision: editing.revision }) as InvitationsResponse);
      setEditing(null);
      await onChanged(t('The groups were saved. Nobody was emailed.'));
    } catch (caught) {
      onError(errorText(caught));
    } finally {
      setSaving(false);
    }
  }

  const name = (id: number): string => groups.find((group) => group.id === id)?.name ?? t('Deleted group');

  return (
    <section className="border-border space-y-4 rounded-md border p-3" data-test="admin-invitation-groups">
      <div>
        <h3 className="text-sm font-medium">{t('Groups for people who are invited')}</h3>
        <p className="text-muted-foreground text-xs">
          {t('Choose access groups for someone before they first sign in. They join them when they accept, and get what each group gives, in other applications too.')}
        </p>
      </div>

      {list === null ? (
        <p className="text-muted-foreground text-sm">{t('Loading…')}</p>
      ) : list.pending.length === 0 ? (
        <p className="text-muted-foreground text-sm">{t('No pending invitations.')}</p>
      ) : (
        <ul className="border-border divide-border divide-y rounded-md border">
          {list.pending.map((invitation) => (
            <li key={invitation.id} className="space-y-2 px-3 py-2 text-sm">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="min-w-0">
                  <span className="font-medium break-all">{invitation.email}</span>{' '}
                  <span className="text-muted-foreground text-xs">
                    {[sentBy(invitation), t('Until :date', { date: formatDate(invitation.expires_at) })].join(' · ')}
                  </span>
                  <span className="block">{invitation.group_ids.length === 0 ? t('No groups') : invitation.group_ids.map(name).join(' · ')}</span>
                </span>
                {editing?.id === invitation.id || groups.length === 0 ? null : (
                  <Button type="button" variant="outline" size="sm" disabled={saving} aria-label={t('Change groups for :email', { email: invitation.email })}
                    onClick={() => setEditing({ id: invitation.id, revision: invitation.revision, chosen: invitation.group_ids.filter((id) => groups.some((group) => group.id === id)) })}>
                    {t('Change groups')}
                  </Button>
                )}
              </div>
              {invitation.groups_lapsed ? (
                <p className="text-destructive text-xs">{t('Whoever chose these groups can no longer give them, so the person would not join them. Save them again to give them yourself.')}</p>
              ) : null}
              {editing?.id === invitation.id ? (
                <form className="space-y-2" onSubmit={(event) => { event.preventDefault(); void save(); }}>
                  <fieldset disabled={saving} className="border-border max-h-60 space-y-1 overflow-y-auto rounded-md border p-2">
                    <legend className="sr-only">{t('Groups for :email', { email: invitation.email })}</legend>
                    {groups.map((group) => (
                      <label key={group.id} className="flex items-start gap-2">
                        <input type="checkbox" className="mt-1" checked={editing.chosen.includes(group.id)}
                          onChange={(event) => setEditing({
                            ...editing,
                            chosen: event.target.checked ? [...editing.chosen, group.id] : editing.chosen.filter((id) => id !== group.id),
                          })} />
                        {group.name}
                      </label>
                    ))}
                  </fieldset>
                  <div className="flex gap-2">
                    <Button type="submit" size="sm" disabled={saving}>{t('Save groups')}</Button>
                    <Button type="button" size="sm" variant="outline" disabled={saving} onClick={() => setEditing(null)}>{t('Cancel')}</Button>
                  </div>
                </form>
              ) : null}
            </li>
          ))}
        </ul>
      )}

      {list !== null && list.accepted.length > 0 ? (
        <div className="space-y-1">
          <h4 className="text-sm font-medium">{t('Recently accepted')}</h4>
          <ul className="border-border divide-border divide-y rounded-md border">
            {list.accepted.map((invitation) => (
              <li key={invitation.id} className="px-3 py-2 text-sm">
                <span className="font-medium break-all">{invitation.email}</span>{' '}
                <span className="text-muted-foreground text-xs">{t('Accepted :date', { date: formatDate(invitation.accepted_at) })}</span>
                {invitation.groups.map((group) => (
                  <span key={group.id} className="block">
                    {group.reason === null ? t('Joined :group', { group: group.name ?? t('Deleted group') }) : (
                      <><strong className="font-medium">{t('Not added to :group', { group: group.name ?? t('Deleted group') })}</strong> {group.reason}</>
                    )}
                  </span>
                ))}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}
