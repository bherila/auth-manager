import { useEffect, useState } from 'react';

import type { AccessListResponse } from '@/admin-directory/types';
import { errorText } from '@/admin-directory/types';
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle, AlertDialogTrigger,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { fetchWrapper } from '@/fetchWrapper';

interface Props {
  name: string;
  base: string;
  disabled: boolean;
  onApplied: (list: AccessListResponse, removed: number) => Promise<void>;
  onError: (message: string) => void;
}

interface Preview {
  revision: string;
  coverage: 'everyone' | 'all_users' | null;
  people: string[];
}

export function CleanupDialog({ name, base, disabled, onApplied, onError }: Props) {
  const [open, setOpen] = useState(false);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [saving, setSaving] = useState(false);
  const count = preview?.people.length ?? 0;
  const label = count === 1 ? '1 entry' : count + ' entries';
  const url = base + '/cleanup';

  useEffect(() => {
    if (!open) return;
    let current = true;
    void fetchWrapper.get(url).then((result) => {
      if (current) setPreview(result as Preview);
    }).catch((error) => {
      if (!current) return;
      setOpen(false);
      onError(errorText(error));
    });
    return () => { current = false; };
  }, [open, url, onError]);

  async function remove() {
    if (saving || disabled || !preview || count === 0) return;
    setSaving(true);
    try {
      const result = await fetchWrapper.post(url, { revision: preview.revision }) as AccessListResponse & { removed: number };
      setOpen(false);
      await onApplied(result, result.removed);
    } catch (error) {
      setOpen(false);
      onError(errorText(error));
    } finally {
      setSaving(false);
    }
  }

  return (
    <AlertDialog open={open} onOpenChange={(next) => {
      if (saving) return;
      if (next) setPreview(null);
      setOpen(next);
    }}>
      <AlertDialogTrigger render={<Button type="button" variant="outline" size="sm" />} disabled={disabled}>
        Clean up ACL
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Clean up sign-in rules for {name}?</AlertDialogTitle>
          <AlertDialogDescription>
            {!preview ? 'Checking individual permissions…' : count === 0
              ? 'No individual sign-in rules are redundant.'
              : <><strong>{preview.coverage === 'everyone' ? 'Everyone' : 'Authenticated Users'}</strong> already covers these accounts. Removing individual sign-in rules preserves current access. If you remove the broader rule later, these people may lose access.</>}
          </AlertDialogDescription>
        </AlertDialogHeader>
        {preview && count > 0 && (
          <div className="space-y-2">
            <p className="text-sm font-medium">{label} to remove</p>
            <ul className="max-h-56 divide-y overflow-y-auto rounded-md border text-sm">
              {preview.people.map((email, i) => <li className="break-all px-3 py-2" key={i}>{email}</li>)}
            </ul>
            <p className="text-muted-foreground text-xs">Denies, test logins, group rules, invitation permissions and administrator permissions stay in place.</p>
          </div>
        )}
        <AlertDialogFooter>
          <AlertDialogCancel disabled={saving}>{preview && !count ? 'Close' : 'Cancel'}</AlertDialogCancel>
          {count > 0 && <AlertDialogAction variant="destructive" disabled={disabled || saving} onClick={() => void remove()}>
            {saving ? 'Removing…' : 'Remove ' + label}
          </AlertDialogAction>}
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
