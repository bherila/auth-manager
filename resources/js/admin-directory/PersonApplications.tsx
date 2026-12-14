import { ArrowUpRight } from 'lucide-react';
import { useEffect, useState } from 'react';

import { PrincipalIcon } from '@/admin-applications/PrincipalIcon';
import { BUILT_IN_LABELS, entryPrincipal } from '@/admin-applications/types';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';

import { EffectPill } from './access-list-parts';
import type { AccessEntry, DirectoryUser } from './types';
import { errorText } from './types';

interface PersonApplication {
  key: string;
  name: string;
  enabled: boolean;
  access_list_active: boolean;
  allowed: boolean;
  /** The entries that decide, for an application with an active list. */
  deciding: AccessEntry[];
  invite: { in_force: boolean; allowed: boolean } | null;
  /** Without a list: a direct grant and the groups that link this person to it. */
  grants: { direct: boolean; groups: string[] } | null;
}

function reason(application: PersonApplication): string {
  if (application.grants !== null) {
    const parts = [
      ...(application.grants.direct ? ['a direct grant'] : []),
      ...(application.grants.groups.length > 0 ? [`group ${application.grants.groups.join(', ')}`] : []),
    ];

    return parts.length === 0 ? 'No grant or group gives it.' : `Through ${parts.join(' and ')}.`;
  }

  return application.deciding.length === 0 ? 'No entry on its list matches them.' : '';
}

/**
 * Every application and whether this person may sign in, with what decides it: the deciding
 * entries of an access list, or the grant and groups of an application without one.
 */
export function PersonApplications({ user, revision, onError }: { user: DirectoryUser; revision: string; onError: (message: string) => void }) {
  const [applications, setApplications] = useState<PersonApplication[] | null>(null);

  useEffect(() => {
    let current = true;
    void fetchWrapper.get(appPath(`/api/admin/users/${user.id}/applications`))
      .then((response) => { if (current) setApplications((response as { applications: PersonApplication[] }).applications); })
      .catch((caught) => { if (current) onError(errorText(caught)); });

    return () => { current = false; };
    // The revision changes whenever the person's grants, groups or status do.
  }, [user.id, revision]);

  if (applications === null) {
    return <p className="text-muted-foreground text-sm">Loading…</p>;
  }
  if (applications.length === 0) {
    return <p className="text-muted-foreground text-sm">No applications are registered.</p>;
  }

  return (
    <ul className="border-border divide-border divide-y rounded-md border" data-test="admin-person-applications">
      {applications.map((application) => (
        <li key={application.key} className="flex flex-wrap items-start gap-3 px-3 py-2 text-sm">
          <span className="min-w-0 flex-1">
            <span className="flex items-center gap-2">
              <span className={`font-medium ${application.enabled ? '' : 'text-muted-foreground'}`}>{application.name}</span>
              <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${application.allowed ? 'bg-success/10 text-success' : 'bg-muted text-muted-foreground'}`}>
                {application.allowed ? 'Can sign in' : 'No access'}
              </span>
              {!application.enabled ? <span className="text-muted-foreground text-xs">disabled</span> : null}
            </span>
            {application.deciding.length > 0 ? (
              <span className="mt-1 flex flex-wrap gap-2">
                {application.deciding.map((entry) => (
                  <span key={entry.id} className="inline-flex items-center gap-1 text-xs">
                    <PrincipalIcon principal={entryPrincipal(entry)} className="size-5" />
                    {entry.label ?? BUILT_IN_LABELS[entry.principal as keyof typeof BUILT_IN_LABELS] ?? entry.principal}
                    <EffectPill effect={entry.effect} />
                  </span>
                ))}
              </span>
            ) : null}
            {reason(application) !== '' ? <span className="text-muted-foreground block text-xs">{reason(application)}</span> : null}
            {application.invite?.in_force ? (
              <span className="text-muted-foreground block text-xs">{application.invite.allowed ? 'May invite others.' : 'May not invite.'}</span>
            ) : null}
          </span>
          <a href={appPath(`/admin/applications?app=${encodeURIComponent(application.key)}`)} className="text-primary inline-flex items-center gap-1 text-xs hover:underline">
            {application.access_list_active ? 'Access list' : 'Application'} <ArrowUpRight className="size-3" aria-hidden="true" />
          </a>
        </li>
      ))}
    </ul>
  );
}
