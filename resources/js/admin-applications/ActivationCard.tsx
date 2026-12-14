import { ShieldCheck } from 'lucide-react';
import { useState } from 'react';

import { EffectPill } from '@/admin-directory/access-list-parts';
import { errorText } from '@/admin-directory/types';
import { useConfirm } from '@/components/confirm-dialog';
import { Button } from '@/components/ui/button';
import { fetchWrapper } from '@/fetchWrapper';

import { PrincipalIcon } from './PrincipalIcon';
import type { Activation, NamedGrant, Principal, RegisteredApplication } from './types';
import { BUILT_IN_LABELS } from './types';

interface ActivationCardProps {
  application: RegisteredApplication;
  base: string;
  onReload: () => Promise<void>;
  onChanged: (message: string) => Promise<void>;
  onError: (message: string) => void;
}

const SHOWN = 8;

function Grants({ title, grants, total }: { title: string; grants: NamedGrant[]; total: number }) {
  if (total === 0) return null;

  return (
    <div>
      <p className="text-sm font-medium">{title} ({total})</p>
      <ul className="text-muted-foreground mt-1 text-xs">
        {grants.slice(0, SHOWN).map((grant) => (
          <li key={`${grant.subject}:${grant.oauth_client_id}`}>{grant.name ?? `Account ${grant.subject}`}{grant.client !== null ? ` · ${grant.client}` : ''}</li>
        ))}
        {total > SHOWN ? <li>and {total - SHOWN} more</li> : null}
      </ul>
    </div>
  );
}

/**
 * An application still decided by direct grants and groups. Switching builds its list from
 * exactly those grants and groups: preview first, which writes nothing, then apply.
 */
export function ActivationCard({ application, base, onReload, onChanged, onError }: ActivationCardProps) {
  const [preview, setPreview] = useState<Activation | null>(null);
  const confirm = useConfirm();
  const [everyone, setEveryone] = useState<boolean | null>(null);
  // The sign-up choice the shown preview was computed with: Apply waits until it matches.
  const [previewed, setPreviewed] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);

  async function load(choice: boolean | null): Promise<void> {
    setBusy(true);
    try {
      const response = await fetchWrapper.post(`${base}/activation`, { apply: false, ...(choice === null ? {} : { everyone: choice }) }) as { activation: Activation };
      setPreview(response.activation);
      setPreviewed(choice);
    } catch (caught) {
      onError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  function choose(choice: boolean): void {
    setEveryone(choice);
    void load(choice);
  }

  const current = preview !== null && (!preview.sign_up_enabled || (everyone !== null && previewed === everyone));

  async function apply(): Promise<void> {
    if (preview === null || !current) return;
    if (!(await confirm({ title: `Switch ${application.name} to its access list?`, description: 'From now on the list decides who may sign in.', confirmLabel: 'Switch to access list' }))) return;
    setBusy(true);
    try {
      const response = await fetchWrapper.post(`${base}/activation`, { apply: true, ...(preview.sign_up_enabled ? { everyone } : {}) }) as { activation: Activation };
      await onReload();
      await onChanged(`${application.name} now uses its access list.${response.activation.granted_total + response.activation.revoked_total > 0 ? ` ${response.activation.granted_total} grants added, ${response.activation.revoked_total} removed.` : ''}`);
    } catch (caught) {
      onError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="border-border space-y-4 rounded-xl border p-5" data-test="admin-access-activation">
      <div className="flex gap-3">
        <span className="bg-primary/10 text-primary flex size-10 shrink-0 items-center justify-center rounded-lg"><ShieldCheck className="size-5" aria-hidden="true" /></span>
        <div>
          <h3 className="font-semibold">{application.name} is decided by grants and groups</h3>
          <p className="text-muted-foreground mt-1 text-sm">
            {application.people} {application.people === 1 ? 'person' : 'people'} can sign in today through direct grants and group links. An access list
            says the same thing as named entries you can allow or deny, including Everyone, All users and Administrators, and adds invite rules and codes.
          </p>
        </div>
      </div>

      {preview === null ? (
        <Button type="button" onClick={() => void load(null)} disabled={busy}>{busy ? 'Preparing…' : 'Preview the switch'}</Button>
      ) : (
        <div className="space-y-4">
          <div>
            <p className="text-sm font-medium">The list will start with {preview.proposed.length} {preview.proposed.length === 1 ? 'entry' : 'entries'}</p>
            {preview.proposed.length === 0 ? (
              <p className="text-muted-foreground text-xs">Nothing grants {application.name} today, so nobody will be listed.</p>
            ) : (
              <ul className="border-border divide-border mt-2 divide-y rounded-md border text-sm">
                {preview.proposed.map((entry, index) => {
                  const principal: Principal = entry.principal === 'group' ? { kind: 'group', id: entry.access_group_id ?? 0, name: entry.label ?? 'Group' }
                    : entry.principal === 'person' ? { kind: 'person', id: Number(entry.subject), name: entry.label ?? 'Account', email: '' }
                      : { kind: entry.principal };

                  return (
                    <li key={index} className="flex items-center gap-2 px-3 py-1.5">
                      <PrincipalIcon principal={principal} className="size-6" />
                      <span className="flex-1 truncate">{entry.label ?? BUILT_IN_LABELS[entry.principal as keyof typeof BUILT_IN_LABELS] ?? entry.principal}</span>
                      <EffectPill effect={entry.effect} />
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Grants title="Gain sign-in" grants={preview.granted} total={preview.granted_total} />
            <Grants title="Lose sign-in" grants={preview.revoked} total={preview.revoked_total} />
          </div>
          {preview.granted_total + preview.revoked_total === 0 ? <p className="text-muted-foreground text-sm">Nobody gains or loses sign-in.</p> : null}

          {preview.sign_up_enabled ? (
            <fieldset className="border-border space-y-2 rounded-md border p-3 text-sm">
              <legend className="px-1 font-medium">Sign-up through {application.name} is enabled</legend>
              <p className="text-muted-foreground text-xs">A list keeps sign-up open only by allowing Everyone, which also allows every existing account. Choose one; the entries and changes above follow your choice:</p>
              <label className="flex items-start gap-2">
                <input type="radio" name={`${application.key}-signup`} checked={everyone === true} onChange={() => choose(true)} disabled={busy} className="mt-1" />
                <span>Allow Everyone, and keep sign-up open</span>
              </label>
              <label className="flex items-start gap-2">
                <input type="radio" name={`${application.key}-signup`} checked={everyone === false} onChange={() => choose(false)} disabled={busy} className="mt-1" />
                <span>Close sign-up; only the entries above may sign in</span>
              </label>
            </fieldset>
          ) : null}

          <div className="flex flex-wrap gap-2">
            <Button type="button" onClick={() => void apply()} disabled={busy || !current}>
              {busy ? 'Switching…' : 'Switch to the access list'}
            </Button>
            <Button type="button" variant="outline" onClick={() => { setPreview(null); setEveryone(null); setPreviewed(null); }} disabled={busy}>Cancel</Button>
          </div>
        </div>
      )}
    </section>
  );
}
