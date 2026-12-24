import * as React from 'react';

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { t } from '@/lib/i18n';

export interface ConfirmOptions {
  /** A short question, for example "Delete Family?". */
  title: string;
  /** What happens if they continue. */
  description?: React.ReactNode;
  /** Lines listed under the description, such as the changes about to be applied. */
  details?: string[];
  /** The confirming button. Say what it does ("Delete group"), not "OK". */
  confirmLabel?: string;
  cancelLabel?: string;
  /** Red confirming button, for actions that remove access or data. */
  destructive?: boolean;
}

export type Confirm = (options: ConfirmOptions) => Promise<boolean>;

interface Pending { options: ConfirmOptions; resolve: (answer: boolean) => void }

function fallbackConfirm({ title, description, details }: ConfirmOptions): Promise<boolean> {
  const text = [title, typeof description === 'string' ? description : null, details?.join('\n')].filter(Boolean).join('\n\n');
  return Promise.resolve(window.confirm(text));
}

const ConfirmContext = React.createContext<Confirm>(fallbackConfirm);

/** Mount once per page root. `useConfirm()` then opens this dialog instead of `window.confirm`. */
export function ConfirmProvider({ children }: { children: React.ReactNode }): React.JSX.Element {
  const [pending, setPending] = React.useState<Pending | null>(null);
  const [open, setOpen] = React.useState(false);
  const pendingRef = React.useRef<Pending | null>(null);

  const settle = React.useCallback((answer: boolean) => {
    pendingRef.current?.resolve(answer);
    pendingRef.current = null;
    setOpen(false);
  }, []);

  const confirm = React.useCallback<Confirm>((options) => new Promise<boolean>((resolve) => {
    // A second request while one is open answers the first with "no".
    pendingRef.current?.resolve(false);
    const next = { options, resolve };
    pendingRef.current = next;
    setPending(next);
    setOpen(true);
  }), []);

  React.useEffect(() => () => pendingRef.current?.resolve(false), []);

  const options = pending?.options;
  return (
    <ConfirmContext.Provider value={confirm}>
      {children}
      <AlertDialog
        open={open}
        onOpenChange={(next) => { if (!next) settle(false); }}
        onOpenChangeComplete={(next) => { if (!next && pendingRef.current === null) setPending(null); }}
      >
        {options ? (
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{options.title}</AlertDialogTitle>
              {options.description ? <AlertDialogDescription>{options.description}</AlertDialogDescription> : null}
            </AlertDialogHeader>
            {options.details && options.details.length > 0 ? (
              <ul className="max-h-64 list-disc space-y-1 overflow-y-auto rounded-md border bg-muted/40 py-2 pe-3 ps-7 text-sm">
                {options.details.map((line, index) => <li key={index}>{line}</li>)}
              </ul>
            ) : null}
            <AlertDialogFooter>
              <AlertDialogCancel>{options.cancelLabel ?? t('Cancel')}</AlertDialogCancel>
              <AlertDialogAction variant={options.destructive ? 'destructive' : 'default'} onClick={() => settle(true)}>
                {options.confirmLabel ?? t('Continue')}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        ) : null}
      </AlertDialog>
    </ConfirmContext.Provider>
  );
}

/** Ask before a consequential action: `if (!(await confirm({ title: 'Delete Family?' }))) return;` */
export function useConfirm(): Confirm {
  return React.useContext(ConfirmContext);
}
