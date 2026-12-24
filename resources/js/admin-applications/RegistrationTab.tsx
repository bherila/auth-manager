import { Globe, ImageUp, Link2, Search, Trash2 } from 'lucide-react';
import { FormEvent, useRef, useState } from 'react';

import { errorText } from '@/admin-directory/types';
import { useConfirm } from '@/components/confirm-dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';
import { t } from '@/lib/i18n';
import { tx } from '@/lib/i18n-nodes';
import { webUrl } from '@/lib/safe-url';

import { AppIcon } from './AppIcon';
import type { IconCandidate, IconSource, RegisteredApplication, RegistryResponse } from './types';

const SOURCE_TEXT: Record<IconSource, string> = {
  upload: t('Uploaded by an administrator'),
  site: t("Imported from the application's site"),
  url: t('A custom address'),
  application: t('Published by the application'),
};

const KIND_TEXT: Record<string, string> = {
  'apple-touch-icon': t('Apple touch icon'),
  'apple-touch-icon-precomposed': t('Apple touch icon'),
  manifest: t('Web app manifest'),
  icon: t('Page icon'),
  'shortcut icon': t('Page icon'),
  conventional: '/apple-touch-icon.png',
};

interface IconPanelProps {
  application: RegisteredApplication;
  lookupEnabled: boolean;
  onSaved: (icon: { url: string | null; source: IconSource | null }, message: string) => Promise<void>;
  onError: (message: string) => void;
}

function IconPanel({ application, lookupEnabled, onSaved, onError }: IconPanelProps) {
  const base = appPath(`/api/admin/applications/${encodeURIComponent(application.key)}/icon`);
  const [busy, setBusy] = useState(false);
  const confirm = useConfirm();
  const [candidates, setCandidates] = useState<IconCandidate[] | null>(null);
  const [custom, setCustom] = useState(application.icon_source === 'url' ? application.icon_url ?? '' : '');
  const file = useRef<HTMLInputElement>(null);

  async function run(action: () => Promise<unknown>, message: string): Promise<void> {
    setBusy(true);
    try {
      const response = await action() as { icon: { url: string | null; source: IconSource | null } };
      setCandidates(null);
      await onSaved(response.icon, message);
    } catch (caught) {
      onError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  async function lookup(): Promise<void> {
    setBusy(true);
    try {
      setCandidates((await fetchWrapper.post(`${base}/lookup`, {}) as { candidates: IconCandidate[] }).candidates);
    } catch (caught) {
      onError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  function upload(files: FileList | null): void {
    const chosen = files?.[0];
    if (chosen === undefined) return;
    const body = new FormData();
    body.append('icon', chosen);
    void run(() => fetchWrapper.post(`${base}/upload`, body), t('The icon was uploaded.'));
    if (file.current !== null) file.current.value = '';
  }

  function saveUrl(event: FormEvent): void {
    event.preventDefault();
    void run(() => fetchWrapper.put(base, { url: custom.trim() }), t('The icon address was saved.'));
  }

  const administratorChose = application.icon_source === 'upload' || application.icon_source === 'url' || application.icon_source === 'site';

  return (
    <section aria-labelledby="icon-heading" className="border-border space-y-4 rounded-xl border p-5">
      <div className="flex items-start gap-4">
        <AppIcon application={application} size="lg" />
        <div className="min-w-0 flex-1">
          <h3 id="icon-heading" className="font-semibold">{t('Icon')}</h3>
          <p className="text-muted-foreground text-sm">
            {application.icon_source === null ? t('No icon: launchers show a tinted placeholder.') : SOURCE_TEXT[application.icon_source]}
          </p>
          {application.icon_publisher ? (
            <p className="text-muted-foreground mt-1 text-xs">
              {administratorChose
                ? t(':application may publish its own icon, but yours wins until you remove it.', { application: application.name })
                : t(':application publishes its own icon. Choosing one here replaces it and stops further updates from the application.', { application: application.name })}
            </p>
          ) : null}
        </div>
      </div>

      <div className="flex flex-wrap gap-2">
        <input ref={file} type="file" accept="image/png,image/jpeg,image/gif,image/webp" className="hidden"
          onChange={(event) => upload(event.target.files)} />
        <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => file.current?.click()}><ImageUp /> {t('Upload…')}</Button>
        {lookupEnabled ? (
          <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void lookup()}><Search /> {t('Find on :site', { site: new URL(application.launch_url).host })}</Button>
        ) : null}
        {application.icon_url !== null ? (
          <Button type="button" variant="ghost" size="sm" disabled={busy}
            onClick={() => void (async () => {
              if (await confirm({ title: t('Remove the icon of :application?', { application: application.name }), description: t('Launchers show the colored window glyph instead.'), confirmLabel: t('Remove icon'), destructive: true })) {
                await run(() => fetchWrapper.delete(base, {}), t('The icon was removed.'));
              }
            })()}>
            <Trash2 /> {t('Remove')}
          </Button>
        ) : null}
      </div>
      <p className="text-muted-foreground text-xs">{t('PNG, JPEG, GIF or WebP up to 1 MB. Uploads and imports are fitted to a square and served from this provider.')}</p>

      {candidates !== null ? (
        <div className="space-y-2" data-test="admin-icon-candidates">
          <p className="text-sm font-medium">{t('Icons the site declares')}</p>
          {candidates.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t('The site declares no icon this provider can use.')}</p>
          ) : (
            <ul className="grid grid-cols-2 gap-2 sm:grid-cols-4" role="list">
              {candidates.map((candidate) => (
                <li key={candidate.url}>
                  <button type="button" disabled={busy} title={candidate.url}
                    className="border-border hover:bg-accent flex w-full flex-col items-center gap-2 rounded-lg border p-3 text-center text-xs disabled:opacity-50"
                    onClick={() => void run(() => fetchWrapper.post(`${base}/import`, { url: candidate.url }), t('The icon was imported from the site.'))}>
                    <span className="bg-muted flex size-14 items-center justify-center overflow-hidden rounded-xl">
                      <img src={webUrl(candidate.url)} alt="" width={56} height={56} referrerPolicy="no-referrer" loading="lazy" className="size-full object-contain"
                        onError={(event) => { event.currentTarget.style.visibility = 'hidden'; }} />
                    </span>
                    <span className="font-medium">{KIND_TEXT[candidate.kind] ?? candidate.kind}</span>
                    <span className="text-muted-foreground">{candidate.sizes ?? t('Size not declared')}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
          <Button type="button" variant="ghost" size="sm" onClick={() => setCandidates(null)}>{t('Close')}</Button>
        </div>
      ) : null}

      <form className="flex flex-wrap items-end gap-2" onSubmit={saveUrl}>
        <div className="min-w-64 flex-1 space-y-1">
          <Label htmlFor={`${application.key}-icon-url`}><Link2 className="me-1 inline size-3.5" aria-hidden="true" />{t('Custom address')}</Label>
          <Input id={`${application.key}-icon-url`} type="url" inputMode="url" placeholder="https://cdn.example.test/icon.png" maxLength={2048}
            value={custom} onChange={(event) => setCustom(event.target.value)} />
        </div>
        <Button type="submit" variant="outline" size="sm" disabled={busy || custom.trim() === ''}>{t('Use this address')}</Button>
        <p className="text-muted-foreground w-full text-xs">{t('Linked, not copied: browsers load it from that address. HTTPS only, without a query.')}</p>
      </form>
    </section>
  );
}

interface RegistrationTabProps {
  application: RegisteredApplication;
  registry: RegistryResponse;
  onSaved: (application: RegisteredApplication, message: string) => Promise<void>;
  onError: (message: string) => void;
}

/** The registration itself: name, where it launches, which OAuth clients it is, and its icon. */
export function RegistrationTab({ application, registry, onSaved, onError }: RegistrationTabProps) {
  const [name, setName] = useState(application.name);
  const [launchUrl, setLaunchUrl] = useState(application.launch_url);
  const [enabled, setEnabled] = useState(application.enabled);
  // A mapped client that is no longer eligible cannot be saved again: it is left out of the
  // selection and named below, as the form without JavaScript does.
  const eligible = new Set(registry.clients.map((client) => client.id));
  const unavailable = application.client_ids.filter((id) => !eligible.has(id));
  const [clientIds, setClientIds] = useState<string[]>(() => application.client_ids.filter((id) => eligible.has(id)));
  const [busy, setBusy] = useState(false);
  const confirm = useConfirm();

  async function save(event: FormEvent): Promise<void> {
    event.preventDefault();
    if (application.enabled && !enabled && !(await confirm({
      title: t('Disable :application?', { application: application.name }),
      description: t('It leaves every launcher, and the provider stops launching it.'),
      confirmLabel: t('Disable application'),
      destructive: true,
    }))) return;
    setBusy(true);
    try {
      const response = await fetchWrapper.put(appPath(`/api/admin/applications/${application.id}`), {
        name, launch_url: launchUrl, enabled, client_ids: clientIds,
      }) as { application: Partial<RegisteredApplication> };
      await onSaved({ ...application, ...response.application }, t('The registration was saved. Anyone who already held a newly mapped client keeps it through a person entry on the access list.'));
    } catch (caught) {
      onError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  function toggle(id: string, on: boolean): void {
    setClientIds((current) => on ? [...current, id] : current.filter((value) => value !== id));
  }

  return (
    <div className="space-y-6">
      <IconPanel application={application} lookupEnabled={registry.icon_lookup} onError={onError}
        onSaved={(icon, message) => onSaved({ ...application, icon_url: icon.url, icon_source: icon.source }, message)} />

      <form className="border-border space-y-4 rounded-xl border p-5" onSubmit={(event) => void save(event)}>
        <h3 className="font-semibold">{t('Registration')}</h3>
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1">
            <Label htmlFor={`${application.key}-key`}>{t('Key')}</Label>
            <Input id={`${application.key}-key`} value={application.key} readOnly disabled className="font-mono" />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${application.key}-name`}>{t('Name')}</Label>
            <Input id={`${application.key}-name`} required maxLength={255} value={name} onChange={(event) => setName(event.target.value)} />
          </div>
          <div className="space-y-1 sm:col-span-2">
            <Label htmlFor={`${application.key}-launch`}><Globe className="me-1 inline size-3.5" aria-hidden="true" />{t('Launch URL')}</Label>
            <Input id={`${application.key}-launch`} type="url" required maxLength={2048} value={launchUrl} onChange={(event) => setLaunchUrl(event.target.value)} />
          </div>
        </div>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={enabled} onChange={(event) => setEnabled(event.target.checked)} /> {t('Enabled: shown in launchers and launched by the provider')}
        </label>
        <fieldset className="space-y-2">
          <legend className="text-sm font-medium">{t('OAuth clients')}</legend>
          {registry.clients.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t('No eligible clients.')}</p>
          ) : (
            <ul className="border-border divide-border max-h-56 divide-y overflow-y-auto rounded-md border text-sm">
              {registry.clients.map((client) => (
                <li key={client.id}>
                  <label className="flex items-center gap-2 px-3 py-1.5">
                    <input type="checkbox" checked={clientIds.includes(client.id)} onChange={(event) => toggle(client.id, event.target.checked)} />
                    <span className="flex-1">{client.name}</span>
                    <span className="text-muted-foreground font-mono text-xs">{client.id.slice(0, 8)}</span>
                  </label>
                </li>
              ))}
            </ul>
          )}
          {unavailable.map((id) => (
            <p key={id} className="text-destructive text-sm">{tx('Client :client is no longer eligible. Saving removes this mapping.', { client: <span className="font-mono">{id.slice(0, 8)}</span> })}</p>
          ))}
          <p className="text-muted-foreground text-xs">{t('Registration never creates a client. The access list decides who may sign in to every mapped client; people already holding a newly mapped client get a person entry, so nobody loses access.')}</p>
        </fieldset>
        <Button type="submit" disabled={busy}>{busy ? t('Saving…') : t('Save registration')}</Button>
      </form>
    </div>
  );
}

interface NewApplicationFormProps {
  registry: RegistryResponse;
  onCreated: (application: RegisteredApplication) => Promise<void>;
  onCancel: () => void;
  onError: (message: string) => void;
}

/** Register another application. Its access list starts with everyone who already holds a grant to its clients. */
export function NewApplicationForm({ registry, onCreated, onCancel, onError }: NewApplicationFormProps) {
  const [key, setKey] = useState('');
  const [name, setName] = useState('');
  const [launchUrl, setLaunchUrl] = useState('');
  const [clientIds, setClientIds] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);

  async function create(event: FormEvent): Promise<void> {
    event.preventDefault();
    setBusy(true);
    try {
      const response = await fetchWrapper.post(appPath('/api/admin/applications'), { key, name, launch_url: launchUrl, enabled: true, client_ids: clientIds }) as { application: Partial<RegisteredApplication> };
      await onCreated({
        id: 0, key, name, launch_url: launchUrl, icon_url: null, icon_source: null, enabled: true, client_ids: clientIds,
        sign_up_enabled: false, icon_publisher: false, people: 0, ...response.application,
      } as RegisteredApplication);
    } catch (caught) {
      onError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="border-border space-y-4 rounded-xl border p-5" onSubmit={(event) => void create(event)}>
      <div>
        <h2 className="text-lg font-semibold">{t('Register an application')}</h2>
        <p className="text-muted-foreground text-sm">{t('Registration does not create OAuth clients or change application permissions. Its access list starts with everyone who already holds one of its clients; add Everyone, Authenticated Users or groups on the Security tab.')}</p>
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="space-y-1">
          <Label htmlFor="new-application-key">{t('Key')}</Label>
          <Input id="new-application-key" required className="font-mono" placeholder="example-app" value={key} onChange={(event) => setKey(event.target.value)} />
        </div>
        <div className="space-y-1">
          <Label htmlFor="new-application-name">{t('Name')}</Label>
          <Input id="new-application-name" required maxLength={255} value={name} onChange={(event) => setName(event.target.value)} />
        </div>
        <div className="space-y-1 sm:col-span-2">
          <Label htmlFor="new-application-launch">{t('Launch URL')}</Label>
          <Input id="new-application-launch" type="url" required placeholder="https://app.example.test/" value={launchUrl} onChange={(event) => setLaunchUrl(event.target.value)} />
        </div>
      </div>
      {registry.clients.length > 0 ? (
        <fieldset className="space-y-2">
          <legend className="text-sm font-medium">{t('OAuth clients')}</legend>
          <ul className="border-border divide-border max-h-48 divide-y overflow-y-auto rounded-md border text-sm">
            {registry.clients.map((client) => (
              <li key={client.id}>
                <label className="flex items-center gap-2 px-3 py-1.5">
                  <input type="checkbox" checked={clientIds.includes(client.id)}
                    onChange={(event) => setClientIds((current) => event.target.checked ? [...current, client.id] : current.filter((id) => id !== client.id))} />
                  {client.name}
                </label>
              </li>
            ))}
          </ul>
        </fieldset>
      ) : null}
      <div className="flex gap-2">
        <Button type="submit" disabled={busy}>{busy ? t('Registering…') : t('Register')}</Button>
        <Button type="button" variant="outline" onClick={onCancel}>{t('Cancel')}</Button>
      </div>
    </form>
  );
}
