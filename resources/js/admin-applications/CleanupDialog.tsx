import { useEffect, useState } from 'react';

import type { AccessListResponse } from '@/admin-directory/types';
import { errorText } from '@/admin-directory/types';
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle, AlertDialogTrigger,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { fetchWrapper } from '@/fetchWrapper';
import { t, tn } from '@/lib/i18n';
import { tx } from '@/lib/i18n-nodes';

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
        {t('Clean up ACL')}
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{t('Clean up sign-in rules for :application?', { application: name })}</AlertDialogTitle>
          <AlertDialogDescription>
            {!preview ? t('Checking individual permissions…') : count === 0
              ? t('No individual sign-in rules are redundant.')
              : tx(':principal already covers these accounts. Removing individual sign-in rules preserves current access. If you remove the broader rule later, these people may lose access.', {
                principal: <strong>{preview.coverage === 'everyone' ? t('Everyone') : t('Authenticated Users')}</strong>,
              })}
          </AlertDialogDescription>
        </AlertDialogHeader>
        {preview && count > 0 && (
          <div className="space-y-2">
            <p className="text-sm font-medium">{tn(count, ':count entry to remove|:count entries to remove')}</p>
            <ul className="max-h-56 divide-y overflow-y-auto rounded-md border text-sm">
              {preview.people.map((email, i) => <li className="break-all px-3 py-2" key={i}>{email}</li>)}
            </ul>
            <p className="text-muted-foreground text-xs">{t('Denies, test logins, group rules, invitation permissions and administrator permissions stay in place.')}</p>
          </div>
        )}
        <AlertDialogFooter>
          <AlertDialogCancel disabled={saving}>{preview && !count ? t('Close') : t('Cancel')}</AlertDialogCancel>
          {count > 0 && <AlertDialogAction variant="destructive" disabled={disabled || saving} onClick={() => void remove()}>
            {saving ? t('Removing…') : tn(count, 'Remove :count entry|Remove :count entries')}
          </AlertDialogAction>}
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
