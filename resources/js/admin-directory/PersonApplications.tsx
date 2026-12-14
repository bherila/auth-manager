import { ArrowUpRight } from 'lucide-react';
import { useEffect, useState } from 'react';

import { PrincipalIcon } from '@/admin-applications/PrincipalIcon';
import { BUILT_IN_LABELS, entryPrincipal } from '@/admin-applications/types';
import { administrationSummary } from '@/admin-applications/verbs';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';

import { EffectPill } from './access-list-parts';
import { shownOwnChoice, type OwnChange, type OwnChoice } from './person-access-changes';
import type { AccessEntry, DirectoryUser } from './types';
import { errorText } from './types';

interface PersonApplication {
  key: string;
  name: string;
  enabled: boolean;
  allowed: boolean;
  /** The entries that decide: every matching deny, otherwise every matching allow. */
  deciding: AccessEntry[];
  /** The person's own entry on the list, if they have one. */
  own: AccessEntry | null;
  invite: { in_force: boolean; allowed: boolean } | null;
  /** The administration verbs the list allows them. */
  administration?: string[];
}

const OWN_CHOICES: { value: OwnChoice; label: string }[] = [
  { value: null, label: 'Not listed' },
  { value: 'allow', label: 'Allow' },
  { value: 'deny', label: 'Deny' },
];

interface PersonApplicationsProps {
  user: DirectoryUser;
  /** Changes whenever the person's grants, groups or status do. */
  revision: string;
  busy: boolean;
  /** Staged changes to their own entries, by application key. */
  staged: Record<string, OwnChange>;
  onStage: (change: OwnChange) => void;
  onError: (message: string) => void;
}

/**
 * Every application, whether this person may sign in, and the entries that decide it. Their own
 * entry, an exception for them alone, is staged here and saved with the page's Apply; everything
 * else on a list is changed on the Applications page.
 */
export function PersonApplications({ user, revision, busy, staged, onStage, onError }: PersonApplicationsProps) {
  const [applications, setApplications] = useState<PersonApplication[] | null>(null);

  useEffect(() => {
    let current = true;
    void fetchWrapper.get(appPath(`/api/admin/users/${user.id}/applications`))
      .then((response) => { if (current) setApplications((response as { applications: PersonApplication[] }).applications); })
      .catch((caught) => { if (current) onError(errorText(caught)); });

    return () => { current = false; };
  }, [user.id, revision]);

  if (applications === null) {
    return <p className="text-muted-foreground text-sm">Loading…</p>;
  }
  if (applications.length === 0) {
    return <p className="text-muted-foreground text-sm">No applications are registered.</p>;
  }

  return (
    <ul className="border-border divide-border divide-y rounded-md border" data-test="admin-person-applications">
      {applications.map((application) => {
        const saved: OwnChoice = application.own?.effect ?? null;
        const own = shownOwnChoice(staged, application.key, saved);
        const unsaved = Object.hasOwn(staged, application.key);

        return (
          <li key={application.key} className="flex flex-wrap items-start gap-3 px-3 py-2 text-sm">
            <span className="min-w-0 flex-1">
              <span className="flex flex-wrap items-center gap-2">
                <span className={`font-medium ${application.enabled ? '' : 'text-muted-foreground'}`}>{application.name}</span>
                <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${application.allowed ? 'bg-success/10 text-success' : 'bg-muted text-muted-foreground'}`}>
                  {application.allowed ? 'Can sign in' : 'No access'}
                </span>
                {unsaved ? <span className="text-primary text-[11px] font-medium">Unsaved</span> : null}
                {!application.enabled ? <span className="rounded-full border border-amber-300 px-2 py-0.5 text-[11px] font-medium text-amber-800 dark:border-amber-800 dark:text-amber-300">Disabled</span> : null}
              </span>
              {application.deciding.length > 0 ? (
                <span className="mt-1 flex flex-wrap gap-2">
                  {application.deciding.map((entry) => (
                    <span key={entry.id} className="inline-flex items-center gap-1 text-xs">
                      <PrincipalIcon principal={entryPrincipal(entry)} className="size-5" />
                      {entry.principal === 'person' ? 'Their own entry' : entry.label ?? BUILT_IN_LABELS[entry.principal as keyof typeof BUILT_IN_LABELS] ?? entry.principal}
                      <EffectPill effect={entry.effect} />
                    </span>
                  ))}
                </span>
              ) : (
                <span className="text-muted-foreground block text-xs">No entry on its list matches them.</span>
              )}
              {application.invite?.in_force ? (
                <span className="text-muted-foreground block text-xs">{application.invite.allowed ? 'May invite others.' : 'May not invite.'}</span>
              ) : null}
              {administrationSummary(application.administration ?? []) !== null ? (
                <span className="text-primary block text-xs" data-test="admin-person-administers">{administrationSummary(application.administration ?? [])} from its access pages.</span>
              ) : null}
            </span>
            <span className="flex flex-col items-end gap-1">
              <span role="group" aria-label={`${user.name}'s own entry on ${application.name}`} className="border-input inline-flex overflow-hidden rounded-md border text-xs"
                data-test="admin-person-own-entry">
                {OWN_CHOICES.map((choice) => (
                  <button key={choice.label} type="button" aria-pressed={own === choice.value} disabled={busy || own === choice.value}
                    onClick={() => onStage({ key: application.key, name: application.name, entryId: application.own?.id ?? null, from: saved, to: choice.value })}
                    className={`px-2 py-1 outline-none focus-visible:ring-2 focus-visible:ring-ring/50 ${own === choice.value
                      ? choice.value === 'deny' ? 'bg-destructive/10 text-destructive font-medium' : choice.value === 'allow' ? 'bg-success/10 text-success font-medium' : 'bg-muted font-medium'
                      : 'hover:bg-accent'}`}>
                    {choice.label}
                  </button>
                ))}
              </span>
              <a href={appPath(`/admin/applications?app=${encodeURIComponent(application.key)}`)} className="text-primary inline-flex items-center gap-1 text-xs hover:underline">
                Access list <ArrowUpRight className="size-3" aria-hidden="true" />
              </a>
            </span>
          </li>
        );
      })}
    </ul>
  );
}
