import { useEffect, useState } from 'react';

import type { Configuration } from '@/admin-federation/configuration';
import { selectStyle } from '@/admin-federation/Editors';
import type { ConfirmOptions } from '@/components/confirm-dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';

import { type DirectoryUser, errorText } from './types';

interface Props {
  user: DirectoryUser;
  busy: boolean;
  confirmThen: (question: ConfirmOptions, action: () => Promise<unknown>, message: string) => void;
}

export function EmergencyDesignation({ user, busy, confirmThen }: Props) {
  const designated = user.emergency_access;
  const path = appPath('/api/admin/users/' + user.id + '/emergency-access');
  const linked = user.linked_identities.length > 0;

  return (
    <>
      <p className="text-muted-foreground text-xs">
        {designated ? 'This administrator always signs in locally. Keep at least one emergency administrator able to sign in.' :
          linked ? 'Unlink upstream identities before designating this administrator.' : 'A designated administrator stays local even when a domain requires upstream sign-in.'}
      </p>
      <Button variant="outline" disabled={busy || (!designated && (linked || user.status !== 'active'))} onClick={() => confirmThen(
        {
          title: designated ? 'Remove emergency access?' : 'Designate an emergency administrator?',
          description: designated ? user.email + ' will be subject to domain sign-in rules.' : user.email + ' will use local sign-in and cannot link an upstream identity.',
          confirmLabel: designated ? 'Remove designation' : 'Designate administrator',
          destructive: designated,
        },
        () => designated ? fetchWrapper.delete(path, {}) : fetchWrapper.put(path, {}),
        designated ? 'Emergency access removed.' : 'Emergency access designated.',
      )}>
        {designated ? 'Remove emergency access' : 'Designate for emergency access'}
      </Button>
    </>
  );
}

export function PersonFederation({ user, busy, confirmThen }: Props) {
  const [config, setConfig] = useState<Configuration>();
  const [error, setError] = useState('');
  const [selected, setSelected] = useState('');
  const [subject, setSubject] = useState('');
  const provider = config?.providers.find((item) => item.key === selected);
  const path = appPath('/api/admin/users/' + user.id + '/linked-identities');
  const canLink = !user.emergency_access && user.linked_identities.length === 0 && user.status === 'active';

  useEffect(() => {
    if (canLink) void fetchWrapper.get(appPath('/api/admin/federation')).then(setConfig).catch((caught) => setError(errorText(caught)));
  }, [canLink]);

  if (user.emergency_access) return <p className="text-sm">Emergency administrators always sign in locally.</p>;
  if (user.linked_identities.length) return (
    <ul className="space-y-3">
      {user.linked_identities.map((link) => (
        <li key={link.id} className="space-y-2 break-all text-sm">
          <p className="font-medium">{link.provider?.display_name ?? 'Removed provider'} · {link.issuer}</p>
          <p>Upstream subject <code>{link.upstream_subject}</code></p>
          <p className="text-muted-foreground text-xs">{link.verification_source === 'administrator' ? 'Administrator binding' : 'Confirmed by upstream sign-in'}
            {link.last_authenticated_at ? ' · Last used ' + new Date(link.last_authenticated_at).toLocaleString() : ' · Never used'}</p>
          <Button variant="outline" disabled={busy} onClick={() => confirmThen(
            {
              title: 'Unlink ' + user.email + '?',
              description: 'This identity will stop working for sign-in. Check that the person has another allowed method first.',
              details: [link.issuer, link.upstream_subject], confirmLabel: 'Unlink identity', destructive: true,
            },
            () => fetchWrapper.delete(path + '/' + link.id, {}),
            'Upstream identity unlinked.',
          )}>Unlink identity</Button>
        </li>
      ))}
    </ul>
  );
  if (error) return <p role="alert">{error}</p>;
  if (!canLink || !config?.deployment.enabled || !config.providers.length) {
    return <p className="text-muted-foreground text-sm">No linked identity.</p>;
  }

  return (
    <form className="space-y-3 text-sm" onSubmit={(event) => {
      event.preventDefault();
      if (!provider) return;
      confirmThen({
        title: 'Allow this identity to sign in as ' + user.email + '?',
        description: 'Verify the issuer and stable subject independently. A matching email alone does not prove ownership.',
        details: [provider.issuer, subject], confirmLabel: 'Link identity',
      }, () => fetchWrapper.post(path, { provider: provider.key, upstream_subject: subject }), 'Upstream identity linked.');
    }}>
      <label className="block">Auth Manager provider
        <select required className={selectStyle} value={selected} onChange={(event) => setSelected(event.target.value)}>
          <option value="">Choose a provider</option>
          {config.providers.map((item) => <option key={item.key} value={item.key}>{item.display_name} · {item.issuer}</option>)}
        </select>
      </label>
      <label className="block">Stable upstream subject
        <Input required maxLength={191} autoComplete="off" value={subject} onChange={(event) => setSubject(event.target.value)} />
      </label>
      <Button type="submit" variant="outline" disabled={busy || !provider || !subject}>Link identity</Button>
    </form>
  );
}
