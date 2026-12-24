import { ArrowUpRight } from 'lucide-react';
import { useEffect, useState } from 'react';

import { PrincipalIcon } from '@/admin-applications/PrincipalIcon';
import { BUILT_IN_LABELS, entryPrincipal } from '@/admin-applications/types';
import { administrationSummary } from '@/admin-applications/verbs';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';
import { t } from '@/lib/i18n';

import { EffectPill } from './access-list-parts';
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

interface PersonApplicationsProps {
  user: DirectoryUser;
  /** Changes whenever the person's grants, groups or status do. */
  revision: string;
  onError: (message: string) => void;
}

function accessListHref(key: string): string {
  return appPath(`/admin/applications?app=${encodeURIComponent(key)}`);
}

function entryLabel(entry: AccessEntry): string {
  return entry.principal === 'person' ? t('Their own entry') : entry.label ?? BUILT_IN_LABELS[entry.principal as keyof typeof BUILT_IN_LABELS] ?? entry.principal;
}

/**
 * Every application, whether this person may sign in, and the entries that decide it. Read only:
 * each entry opens that application's access list, where it is changed next to everyone else's.
 */
export function PersonApplications({ user, revision, onError }: PersonApplicationsProps) {
  const [applications, setApplications] = useState<PersonApplication[] | null>(null);

  useEffect(() => {
    let current = true;
    void fetchWrapper.get(appPath(`/api/admin/users/${user.id}/applications`))
      .then((response) => { if (current) setApplications((response as { applications: PersonApplication[] }).applications); })
      .catch((caught) => { if (current) onError(errorText(caught)); });

    return () => { current = false; };
  }, [user.id, revision]);

  if (applications === null) {
    return <p className="text-muted-foreground text-sm">{t('Loading…')}</p>;
  }
  if (applications.length === 0) {
    return <p className="text-muted-foreground text-sm">{t('No applications are registered.')}</p>;
  }

  return (
    <div className="space-y-2">
      <div className="border-border overflow-x-auto rounded-md border">
        <table className="w-full text-start text-sm" data-test="admin-person-applications">
          <thead className="bg-muted/50 text-muted-foreground text-xs">
            <tr>
              <th scope="col" className="px-3 py-2 font-medium">{t('Application')}</th>
              <th scope="col" className="px-3 py-2 font-medium">{t('Sign in')}</th>
              <th scope="col" className="px-3 py-2 font-medium">{t('Decided by')}</th>
              <th scope="col" className="px-3 py-2 font-medium">{t('Own entry')}</th>
            </tr>
          </thead>
          <tbody className="divide-border divide-y">
            {applications.map((application) => {
              const href = accessListHref(application.key);
              const administers = administrationSummary(application.administration ?? []);

              return (
                <tr key={application.key} className="align-top">
                  <th scope="row" className="px-3 py-2 font-normal">
                    <a href={href} className={`inline-flex items-center gap-1 font-medium hover:underline ${application.enabled ? '' : 'text-muted-foreground'}`}
                      aria-label={t(':application: open its access list', { application: application.name })}>
                      {application.name} <ArrowUpRight className="size-3" aria-hidden="true" />
                    </a>
                    {!application.enabled ? <span className="text-muted-foreground block text-xs">{t('Disabled')}</span> : null}
                    {application.invite?.in_force ? (
                      <span className="text-muted-foreground block text-xs">{application.invite.allowed ? t('May invite others.') : t('May not invite.')}</span>
                    ) : null}
                    {administers !== null ? (
                      <span className="text-ui-title block text-xs" data-test="admin-person-administers">{administers}</span>
                    ) : null}
                  </th>
                  <td className="px-3 py-2">
                    <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${application.allowed ? 'bg-success/10 text-success' : 'bg-muted text-muted-foreground'}`}>
                      {application.allowed ? t('Allowed') : t('No access')}
                    </span>
                  </td>
                  <td className="px-3 py-2">
                    {application.deciding.length > 0 ? (
                      <span className="flex flex-wrap gap-2">
                        {application.deciding.map((entry) => (
                          <a key={entry.id} href={href} className="inline-flex items-center gap-1 text-xs hover:underline">
                            <PrincipalIcon principal={entryPrincipal(entry)} className="size-5" />
                            {entryLabel(entry)}
                            <EffectPill effect={entry.effect} />
                          </a>
                        ))}
                      </span>
                    ) : (
                      <span className="text-muted-foreground text-xs">{t('No entry matches them.')}</span>
                    )}
                  </td>
                  <td className="px-3 py-2" data-test="admin-person-own-entry">
                    {application.own !== null ? (
                      <a href={href} className="inline-flex items-center gap-1 text-xs hover:underline"><EffectPill effect={application.own.effect} /></a>
                    ) : (
                      <span className="text-muted-foreground text-xs">{t('None')}</span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p className="text-muted-foreground text-xs">
        {t("Each entry opens that application's access list, where it's edited next to everyone else's, so it's clear when a group fits better than a one-off entry.")}
      </p>
    </div>
  );
}
