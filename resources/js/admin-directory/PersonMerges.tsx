import { FormEvent, useCallback, useEffect, useState } from 'react';

import type { ConfirmOptions } from '@/components/confirm-dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';
import { formatDateTime, formatList, t, tn } from '@/lib/i18n';

import { type DirectoryUser, errorText } from './types';

interface Account { id: number; name: string; email: string }

interface MergesResponse {
  merges: { id: string; email: string | null; merged_at: string; applications: { name: string; confirmed_at: string | null }[] }[];
  possible_duplicates: Account[];
}

interface Preview {
  account: Account & { revision: string };
  refusal: string | null;
  passkeys: number;
  linked_identities: number;
  shared_applications: string[];
}

interface Props {
  user: DirectoryUser;
  busy: boolean;
  confirmThen: (question: ConfirmOptions, action: () => Promise<unknown>, message: string) => void;
}

/** Merge another account of the same person into this one, and see which applications have caught up. */
export function PersonMerges({ user, busy, confirmThen }: Props) {
  const [data, setData] = useState<MergesResponse | null>(null);
  const [email, setEmail] = useState('');
  const [error, setError] = useState('');
  const [checking, setChecking] = useState(false);
  const path = appPath(`/api/admin/users/${user.id}/merges`);
  const field = `person-${user.id}-merge-email`;

  const load = useCallback(async (): Promise<void> => {
    try {
      setData(await fetchWrapper.get(path) as MergesResponse);
    } catch (caught) {
      setError(errorText(caught));
    }
  }, [path]);

  // The revision changes when a merge or anything else about this account is saved.
  useEffect(() => void load(), [load, user.administration_revision]);

  async function check(address: string): Promise<void> {
    setChecking(true);
    setError('');
    try {
      const preview = await fetchWrapper.post(`${path}/preview`, { email: address }) as Preview;
      if (preview.refusal !== null) {
        setError(preview.refusal);
        return;
      }
      confirmThen(
        {
          title: t('Merge :merged into :kept?', { merged: preview.account.email, kept: user.email }),
          description: t('Do this only if both belong to the same person. This cannot be undone.'),
          details: [
            t(':email stops being a separate account and is signed out everywhere. Signing in with that address then opens :kept.', { email: preview.account.email, kept: user.email }),
            t('This account keeps its password and passkeys, and gains the groups and application access of the other. Where either is denied access, the person stays denied.'),
            ...(preview.passkeys > 0 ? [tn(preview.passkeys, ':count passkey of the merged account stops working.|:count passkeys of the merged account stop working.')] : []),
            ...(preview.linked_identities > 0 ? [tn(preview.linked_identities, ':count linked sign-in of the merged account stops working.|:count linked sign-ins of the merged account stop working.')] : []),
            ...(preview.shared_applications.length > 0
              ? [t('Both accounts may have records in :applications. They are combined only if the application knows how; until then nothing is deleted and it shows here as waiting.', { applications: formatList(preview.shared_applications) })]
              : []),
          ],
          confirmLabel: t('Merge accounts'),
          destructive: true,
        },
        async () => {
          const result = await fetchWrapper.post(path, {
            merge_user_id: preview.account.id, expected_revision: user.administration_revision, merge_revision: preview.account.revision,
          });
          setEmail('');
          await load();

          return result;
        },
        t(':merged was merged into :kept.', { merged: preview.account.email, kept: user.email }),
      );
    } catch (caught) {
      setError(errorText(caught));
    } finally {
      setChecking(false);
    }
  }

  return (
    <div className="space-y-3" data-test="admin-user-merges">
      {data?.possible_duplicates.map((account) => (
        <div key={account.id} className="border-border flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-sm">
          <span>{t(':email reaches the same mailbox.', { email: account.email })}</span>
          <Button type="button" variant="outline" size="sm" disabled={busy || checking || user.status !== 'active'} onClick={() => void check(account.email)}>{t('Merge')}</Button>
        </div>
      ))}
      <form className="grid gap-2 sm:grid-cols-[1fr_auto]" onSubmit={(event: FormEvent) => { event.preventDefault(); void check(email.trim()); }}>
        <div className="space-y-1">
          <Label htmlFor={field}>{t('Email address of the account to merge into this one')}</Label>
          <Input id={field} type="email" required autoComplete="off" value={email} onChange={(event) => setEmail(event.target.value)} />
        </div>
        <Button className="self-end" type="submit" variant="outline" disabled={busy || checking || email.trim() === '' || user.status !== 'active'}>{t('Check')}</Button>
      </form>
      {error ? <p role="alert" className="text-destructive text-sm">{error}</p> : null}
      {data?.merges.map((merge) => {
        const waiting = merge.applications.filter((application) => application.confirmed_at === null).map((application) => application.name);

        return (
          <div key={merge.id} className="text-sm">
            <p>{t(':email was merged on :date.', { email: merge.email ?? t('A former account'), date: formatDateTime(merge.merged_at) })}</p>
            <p className="text-muted-foreground text-xs">
              {waiting.length === 0
                ? t('Every application has moved its records.')
                : t('Waiting for: :applications.', { applications: formatList(waiting) })}
            </p>
          </div>
        );
      })}
    </div>
  );
}
