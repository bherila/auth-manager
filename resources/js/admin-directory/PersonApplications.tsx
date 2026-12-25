import { ChevronRight } from 'lucide-react';
import { useEffect, useId, useState } from 'react';

import { PrincipalIcon } from '@/admin-applications/PrincipalIcon';
import { BUILT_IN_LABELS, entryPrincipal } from '@/admin-applications/types';
import { administrationSummary } from '@/admin-applications/verbs';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';
import { formatNumber, t } from '@/lib/i18n';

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

/** What decides one application: a deny is marked, and an allow needs no mark under "Can sign in". */
function Decision({ application }: { application: PersonApplication }) {
  if (application.deciding.length === 0) {
    return <span className="text-muted-foreground text-xs">{t('No matching entry')}</span>;
  }

  return (
    <>
      <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
        {application.allowed ? null : <EffectPill effect="deny" />}
        {application.deciding.map((entry) => (
          <span key={entry.id} className="inline-flex min-w-0 items-center gap-1.5">
            <PrincipalIcon principal={entryPrincipal(entry)} className="size-5" />
            <span className="min-w-0 break-words">{entryLabel(entry)}</span>
          </span>
        ))}
      </span>
      {!application.allowed && application.own?.effect === 'allow' ? (
        <span className="text-muted-foreground mt-1 block text-xs" data-test="admin-person-own-overridden">{t('Their own Allow entry does not count: a deny always wins.')}</span>
      ) : null}
    </>
  );
}

function ApplicationRow({ application }: { application: PersonApplication }) {
  const notes = [
    // Someone who cannot sign in cannot invite either, so that goes without saying.
    application.allowed && application.invite?.in_force ? (application.invite.allowed ? t('May invite others.') : t('May not invite.')) : null,
    administrationSummary(application.administration ?? []),
  ].filter((note) => note !== null);

  return (
    <li className="hover:bg-accent/50 focus-within:bg-accent/50 relative flex items-center gap-3 px-3 py-2.5 text-sm">
      <div className="grid min-w-0 flex-1 gap-x-4 gap-y-1.5 @lg:grid-cols-2 @lg:items-center">
        <div className="min-w-0">
          {/* The link covers the row, so the whole row opens the list and is announced once. */}
          <a href={accessListHref(application.key)} className="font-medium break-words after:absolute after:inset-0 after:z-10"
            aria-label={t(':application: open its access list', { application: application.name })}>
            {application.name}
          </a>
          {application.enabled ? null : (
            <span className="bg-muted text-muted-foreground ms-2 rounded-full px-2 py-0.5 text-[11px] font-medium">{t('Disabled')}</span>
          )}
          {notes.length > 0 ? <p className="text-muted-foreground text-xs">{notes.join(' ')}</p> : null}
        </div>
        <div className="min-w-0"><Decision application={application} /></div>
      </div>
      <ChevronRight className="text-muted-foreground size-4 shrink-0 rtl:rotate-180" aria-hidden="true" />
    </li>
  );
}

/**
 * Every application, by whether this person may sign in, with the entries that decide it. Read
 * only: each row opens that application's access list, where entries are changed next to everyone
 * else's.
 */
export function PersonApplications({ user, revision, onError }: PersonApplicationsProps) {
  const id = useId();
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

  const groups = [
    { key: 'allowed', title: t('Can sign in'), rows: applications.filter((application) => application.allowed) },
    { key: 'refused', title: t('No access'), rows: applications.filter((application) => !application.allowed) },
  ].filter((group) => group.rows.length > 0);

  return (
    <div className="border-border @container overflow-hidden rounded-md border" data-test="admin-person-applications">
      {groups.map((group) => (
        <section key={group.key} aria-labelledby={`${id}-${group.key}`} className="border-border not-first:border-t" data-test={`admin-person-applications-${group.key}`}>
          <h4 id={`${id}-${group.key}`} className="bg-muted/50 text-muted-foreground border-border border-b px-3 py-2 text-xs font-medium">
            {group.title} <span className="tabular-nums">({formatNumber(group.rows.length)})</span>
          </h4>
          <ul className="divide-border divide-y">
            {group.rows.map((application) => <ApplicationRow key={application.key} application={application} />)}
          </ul>
        </section>
      ))}
    </div>
  );
}
