import { FormEvent, useCallback, useEffect, useState } from 'react';

import { useConfirm } from '@/components/confirm-dialog';
import { SignInAgainBar, useFreshSignIn } from '@/components/sign-in-again';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';

import type { DirectoryUser, ImpersonationsResponse } from './types';
import { errorText } from './types';

const REASON_MIN = 10;
const REASON_MAX = 500;

interface ImpersonationPanelProps {
  user: DirectoryUser;
  busy: boolean;
  /** Runs an action the way the rest of the page does: a `redirect` in its result is followed. */
  run: (action: () => Promise<unknown>, message: string) => Promise<void>;
}

/**
 * "View as…" for one person (docs/impersonation.md): start a short, read-only sign-in to an
 * application as them, and revoke any that is still running.
 */
export function ImpersonationPanel({ user, busy, run }: ImpersonationPanelProps) {
  const [data, setData] = useState<ImpersonationsResponse | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const confirm = useConfirm();
  // View as needs its own proof, a recent passkey sign-in: an administration sign-in is not one.
  const fresh = useFreshSignIn('view_as');
  const [application, setApplication] = useState('');
  const [reason, setReason] = useState('');
  const key = `person-${user.id}-impersonation`;

  const load = useCallback(async (): Promise<void> => {
    try {
      const response = await fetchWrapper.get(appPath(`/api/admin/users/${user.id}/impersonations`)) as ImpersonationsResponse;
      setData(response);
      setLoadError(null);
      setApplication((current) => (response.options.some((option) => option.key === current) ? current : (response.options[0]?.key ?? '')));
    } catch (caught) {
      setLoadError(errorText(caught));
    }
  }, [user.id]);

  useEffect(() => {
    setData(null);
    setReason('');
    void load();
  }, [load]);

  if (data === null) {
    return loadError === null ? null : <p className="text-destructive text-xs">{loadError}</p>;
  }
  if (!data.enabled) {
    return null;
  }

  const trimmed = reason.trim();

  async function start(event: FormEvent): Promise<void> {
    event.preventDefault();
    if (application === '' || trimmed.length < REASON_MIN) {
      return;
    }
    const name = data?.options.find((option) => option.key === application)?.name ?? application;
    if (!(await confirm({
      title: `View ${name} as ${user.name}?`,
      description: 'They are emailed that an administrator viewed the application as them, with your reason. The session is read-only and ends on its own.',
      confirmLabel: `View as ${user.name}`,
    }))) {
      return;
    }
    await run(
      () => fetchWrapper.post(appPath(`/api/admin/users/${user.id}/impersonations`), { application, reason: trimmed }),
      `Viewing ${name} as ${user.name}.`,
    );
  }

  return (
    <section aria-labelledby={key} className="border-border space-y-3 border-t pt-5">
      <div>
        <h3 id={key} className="text-sm font-semibold">View as</h3>
        <p className="text-muted-foreground mt-1 text-xs">
          Opens an application signed in as this person, read-only and for a few minutes, to see what they see. It needs
          the application&apos;s view-as permission and a recent sign-in with a passkey. The person is told, and it is
          recorded in the audit log.
        </p>
      </div>

      {data.options.length > 0 && (
        <SignInAgainBar state={fresh} inline action={`view an application as ${user.name}`}
          detail="View as needs a recent sign-in with a passkey. You will come straight back here." />
      )}

      {data.options.length === 0 ? (
        <p className="text-muted-foreground text-xs">There is no application you may view as this person.</p>
      ) : (
        <form className="space-y-2" onSubmit={(event) => void start(event)}>
          <div className="space-y-1">
            <Label htmlFor={`${key}-application`}>Application</Label>
            <select id={`${key}-application`} className="border-input bg-background h-9 rounded-md border px-3 text-sm"
              value={application} onChange={(event) => setApplication(event.target.value)}>
              {data.options.map((option) => <option key={option.key} value={option.key}>{option.name}</option>)}
            </select>
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${key}-reason`}>Reason</Label>
            <textarea id={`${key}-reason`} className="border-input bg-background w-full rounded-md border px-3 py-2 text-sm"
              rows={2} minLength={REASON_MIN} maxLength={REASON_MAX} required value={reason}
              onChange={(event) => setReason(event.target.value)} aria-describedby={`${key}-reason-help`} />
            <p id={`${key}-reason-help`} className="text-muted-foreground text-xs">
              {REASON_MIN} to {REASON_MAX} characters. The person reads it.
            </p>
          </div>
          <Button type="submit" variant="outline" disabled={busy || fresh.fresh === false || application === '' || trimmed.length < REASON_MIN}>
            View as {user.name}
          </Button>
        </form>
      )}

      {data.running.length > 0 ? (
        <ul className="space-y-2">
          {data.running.map((running) => (
            <li key={running.id} className="border-border flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs">
              <span>
                {running.application} by {running.actor?.name ?? 'a former administrator'}, until {new Date(running.expires_at).toLocaleTimeString()}
                {running.launched ? '' : ' (not opened yet)'}: {running.reason}
              </span>
              <Button type="button" variant="outline" size="sm" disabled={busy}
                onClick={() => void (async () => {
                  if (await confirm({ title: 'Revoke this view-as session?', description: 'The application stops accepting it at once.', confirmLabel: 'Revoke session', destructive: true })) {
                    await run(
                      () => fetchWrapper.delete(appPath(`/api/admin/users/${user.id}/impersonations/${running.id}`), {}),
                      'The view-as session was revoked.',
                    );
                    await load();
                  }
                })()}>
                Revoke
              </Button>
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}
