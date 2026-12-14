import { useCallback, useEffect, useRef } from 'react';

import { useConfirm } from '@/components/confirm-dialog';
import { discardQuestion, reportUnsaved, unsavedCount } from '@/lib/unsaved-changes';

function warnBeforeUnload(event: BeforeUnloadEvent): void {
  if (unsavedCount() === 0) return;
  event.preventDefault();
  // Older browsers show the prompt only when returnValue is set.
  event.returnValue = '';
}

if (typeof window !== 'undefined') {
  window.addEventListener('beforeunload', warnBeforeUnload);
}

/** Reports this component's staged changes, so the page can ask before dropping them. */
export function useUnsavedChanges(count: number): void {
  const owner = useRef(Symbol('unsaved'));

  useEffect(() => {
    const key = owner.current;
    reportUnsaved(key, count);

    return () => reportUnsaved(key, 0);
  }, [count]);
}

/**
 * Asks before a navigation inside the page that would drop staged changes. Resolves true when
 * there are none, or when the person chooses to discard them.
 */
export function useConfirmDiscard(): () => Promise<boolean> {
  const confirm = useConfirm();

  return useCallback(async () => {
    const question = discardQuestion(unsavedCount());

    return question === null ? true : confirm(question);
  }, [confirm]);
}
