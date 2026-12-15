import { FormEvent, useState } from 'react';

import { errorText } from '@/admin-directory/types';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { fetchWrapper } from '@/fetchWrapper';
import { appPath } from '@/lib/app-path';

export function ConfirmAdministration({ onMessage, onError }: { onMessage: (message: string) => void; onError: (message: string) => void }) {
  const [password, setPassword] = useState('');
  const [confirming, setConfirming] = useState(false);

  async function confirm(event: FormEvent): Promise<void> {
    event.preventDefault();
    setConfirming(true);
    try {
      await fetchWrapper.post(appPath('/api/admin/confirm'), { password });
      onMessage('Provider administration confirmed for five minutes.');
    } catch (caught) {
      onError(errorText(caught));
    } finally {
      setPassword('');
      setConfirming(false);
    }
  }

  return (
    <details className="border-border rounded-md border text-sm">
      <summary className="hover:bg-accent cursor-pointer px-4 py-2 font-medium">Confirm provider administration</summary>
      <div className="border-border space-y-2 border-t p-4">
        <p className="text-muted-foreground text-xs">
          Changing administrators, federation, emergency access, linked identities or passkeys requires a credential confirmed in the last five minutes.
          If your sign-in rule allows it, sign in again with a passkey or confirm your current password here.
        </p>
        <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => void confirm(event)}>
          <div className="space-y-1">
            <Label htmlFor="administration-password">Your current password</Label>
            <Input id="administration-password" type="password" autoComplete="current-password" value={password}
              onChange={(event) => setPassword(event.target.value)} required />
          </div>
          <Button type="submit" variant="outline" disabled={confirming || password === ''}>
            {confirming ? 'Confirming…' : 'Confirm'}
          </Button>
        </form>
      </div>
    </details>
  );
}
