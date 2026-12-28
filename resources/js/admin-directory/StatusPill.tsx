import { Pill } from 'bwh-ui';

import { t } from '@/lib/i18n';

import type { DirectoryUser } from './types';

/** Status in words, never colour alone. */
export function StatusPill({ user }: { user: Pick<DirectoryUser, 'status' | 'roles' | 'email_bounced_at'> }) {
  const active = user.status === 'active';

  return (
    <span className="flex shrink-0 gap-1">
      {user.roles.includes('admin') ? <Pill>{t('Admin')}</Pill> : null}
      {user.email_bounced_at ? <Pill tone="alert" data-test="admin-user-email-bounced-pill">{t('Mail bounced')}</Pill> : null}
      <Pill tone={active ? 'ok' : 'alert'}>{active ? t('Active') : user.status === 'merged' ? t('Merged') : t('Inactive')}</Pill>
    </span>
  );
}
