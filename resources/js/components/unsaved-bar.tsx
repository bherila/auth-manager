import { Button } from '@/components/ui/button';
import { t, tn } from '@/lib/i18n';

interface UnsavedBarProps {
  count: number;
  busy: boolean;
  onDiscard: () => void;
  onApply: () => void;
}

/**
 * The bar under staged access changes: nothing is saved until Apply, as in a Windows security
 * dialog. Checkboxes and choices stage; buttons that name an action (Add, Remove, Delete) act at once.
 */
export function UnsavedBar({ count, busy, onDiscard, onApply }: UnsavedBarProps) {
  return (
    <div className="border-border bg-background sticky bottom-0 flex flex-wrap items-center justify-between gap-2 border-t py-3" data-test="unsaved-bar">
      <span className="text-muted-foreground text-sm" aria-live="polite">
        {count === 0 ? t('No unsaved changes.') : tn(count, ':count unsaved change.|:count unsaved changes.')}
      </span>
      <span className="flex gap-2">
        <Button type="button" variant="outline" disabled={busy || count === 0} onClick={onDiscard}>{t('Discard')}</Button>
        <Button type="button" disabled={busy || count === 0} onClick={onApply}>{busy ? t('Applying…') : t('Apply')}</Button>
      </span>
    </div>
  );
}
