import { useCallback, useEffect, useRef, useState } from 'react';

import { errorText } from '@/admin-directory/types';
import { Button } from '@/components/ui/button';
import { useUnsavedChanges } from '@/components/use-unsaved-changes';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';

import { connectionsBelow, levelNotes } from './minimum-sign-in';
import type { MinimumSignIn, RegisteredApplication, SignInLevel } from './types';

const CHOICES: { level: SignInLevel | null; label: string; hint: string }[] = [
  { level: null, label: 'Any sign-in', hint: 'Whatever the provider accepts.' },
  { level: 'mfa', label: 'Two steps, or a passkey', hint: 'A password followed by an emailed code, or a passkey. Trusted browsers are asked for the code too.' },
  { level: 'phishing-resistant', label: 'Passkey only', hint: 'A passkey confirmed with a fingerprint, face or device PIN.' },
];

interface MinimumSignInPanelProps {
  application: RegisteredApplication;
  onChanged: (message: string) => Promise<void>;
  onError: (message: string) => void;
}

/** The weakest sign-in the application accepts, and what happens to connections made with a weaker one. */
export function MinimumSignInPanel({ application, onChanged, onError }: MinimumSignInPanelProps) {
  const url = appPath(`/api/admin/applications/${encodeURIComponent(application.key)}/minimum-sign-in`);
  const [settings, setSettings] = useState<MinimumSignIn | null>(null);
  const [level, setLevel] = useState<SignInLevel | null>(null);
  const [stop, setStop] = useState(false);
  const [busy, setBusy] = useState(false);
  const onErrorRef = useRef(onError);
  onErrorRef.current = onError;

  const show = useCallback((next: MinimumSignIn): void => {
    setSettings(next);
    setLevel(next.level);
    setStop(false);
  }, []);

  useEffect(() => {
    void fetchWrapper.get(url)
      .then((response) => show(response as MinimumSignIn))
      .catch((caught) => onErrorRef.current(errorText(caught)));
  }, [url, show]);

  const below = settings === null ? 0 : connectionsBelow(settings, level);
  const stopping = stop && below > 0;
  const changed = settings !== null && (level !== settings.level || stopping);
  useUnsavedChanges(changed ? 1 : 0);

  if (settings === null) return null;

  async function save(): Promise<void> {
    setBusy(true);
    try {
      show(await fetchWrapper.put(url, { level, existing: stopping ? 'stop' : 'keep' }) as MinimumSignIn);
      await onChanged(`The minimum sign-in for ${application.name} was saved.`);
    } catch (caught) {
      onError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="minimum-sign-in-heading" className="border-border space-y-3 rounded-md border p-3" data-test="admin-minimum-sign-in">
      <div>
        <h3 id="minimum-sign-in-heading" className="text-sm font-semibold">Minimum sign-in</h3>
        <p className="text-muted-foreground text-xs">
          The weakest sign-in {application.name} accepts. Someone signed in with less is asked to sign in again before they continue.
        </p>
      </div>
      <fieldset disabled={busy} className="space-y-2">
        <legend className="sr-only">Minimum sign-in</legend>
        {CHOICES.map((choice) => (
          <label key={choice.label} className="flex items-start gap-2 text-sm">
            <input type="radio" name="minimum-sign-in" className="mt-0.5 size-4 accent-current" checked={level === choice.level}
              onChange={() => { setLevel(choice.level); setStop(false); }} />
            <span>
              <span className="font-medium">{choice.label}</span>
              <span className="text-muted-foreground block text-xs">{choice.hint}</span>
            </span>
          </label>
        ))}
      </fieldset>
      {levelNotes(settings, level).length > 0 ? (
        <ul className="text-muted-foreground list-disc space-y-1 pl-5 text-xs">
          {levelNotes(settings, level).map((note) => <li key={note}>{note}</li>)}
        </ul>
      ) : null}
      {below > 0 ? (
        <fieldset disabled={busy} className="bg-muted/30 space-y-2 rounded-md p-3 text-sm">
          <legend className="float-left mb-2 w-full font-medium">
            {below} existing {below === 1 ? 'connection was' : 'connections were'} made with a weaker sign-in
          </legend>
          <label className="clear-both flex items-start gap-2">
            <input type="radio" name="minimum-sign-in-existing" className="mt-0.5 size-4 accent-current" checked={!stop} onChange={() => setStop(false)} />
            <span>Keep {below === 1 ? 'it' : 'them'} working until {below === 1 ? 'it expires or is' : 'they expire or are'} disconnected. Signing in again doesn’t end {below === 1 ? 'it' : 'them'}.</span>
          </label>
          <label className="flex items-start gap-2">
            <input type="radio" name="minimum-sign-in-existing" className="mt-0.5 size-4 accent-current" checked={stop} onChange={() => setStop(true)} />
            <span>Stop {below === 1 ? 'it' : 'each one'} at its next refresh. The person must connect again.</span>
          </label>
        </fieldset>
      ) : null}
      {settings.ending > 0 ? (
        <p className="text-muted-foreground text-xs">
          {settings.ending} {settings.ending === 1 ? 'connection ends' : 'connections end'} at {settings.ending === 1 ? 'its' : 'their'} next refresh.
        </p>
      ) : null}
      <Button type="button" size="sm" disabled={busy || !changed} onClick={() => void save()}>Save minimum sign-in</Button>
    </section>
  );
}
