import { AtSign, Globe, X } from 'lucide-react';
import { type KeyboardEvent, useId, useRef, useState } from 'react';

import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { t } from '@/lib/i18n';

import { ruleEntries } from './configuration';

/** A whole domain or one address, told apart by its icon and, for screen readers, in words. */
export function EntryBadge({ entry, onRemove }: { entry: string; onRemove?: () => void }) {
  const address = entry.includes('@');
  const Icon = address ? AtSign : Globe;

  return (
    <span className="border-border bg-muted inline-flex max-w-full items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium">
      <Icon className="text-muted-foreground size-3.5 shrink-0" aria-hidden="true" />
      <span className="sr-only">{address ? t('Email address') : t('Whole domain')}: </span>
      <span className="min-w-0 break-all">{entry}</span>
      {onRemove && (
        <button type="button" className="hover:bg-ui-tint hover:text-ui-tint-fg -me-1 rounded-sm p-0.5" aria-label={t('Remove :name', { name: entry })} onClick={onRemove}>
          <X className="size-3.5" aria-hidden="true" />
        </button>
      )}
    </span>
  );
}

/**
 * The domains and addresses a rule applies to, as one list. Each is a hidden `applies_to` field, and
 * so is text not added yet: saving the form, or keeping it as a draft, never loses what was typed.
 */
export function AppliesTo({ saved, onChange }: { saved: string[]; onChange?: () => void }) {
  const id = useId();
  const [entries, setEntries] = useState(() => ruleEntries(saved));
  const [text, setText] = useState('');
  const input = useRef<HTMLInputElement>(null);

  function change(next: string[]): void {
    setEntries(next);
    onChange?.();
  }

  function add(): void {
    if (text.trim() !== '') change(ruleEntries([...entries, text]));
    setText('');
  }

  function keyDown(event: KeyboardEvent<HTMLInputElement>): void {
    if (event.nativeEvent.isComposing) return;
    if ([',', ';', ' '].includes(event.key) || (event.key === 'Enter' && text.trim() !== '')) {
      event.preventDefault();
      add();
    } else if (event.key === 'Backspace' && text === '' && entries.length > 0) {
      change(entries.slice(0, -1));
    }
  }

  return (
    <div className="space-y-1 sm:col-span-2" role="group" aria-labelledby={`${id}-label`}>
      <label id={`${id}-label`} htmlFor={`${id}-input`}>{t('Domains and email addresses')}</label>
      {entries.length > 0 && (
        <ul className="flex flex-wrap gap-1.5 py-1">
          {entries.map((entry) => (
            <li key={entry} className="flex max-w-full">
              <input type="hidden" name="applies_to" value={entry} />
              <EntryBadge entry={entry} onRemove={() => { change(entries.filter((item) => item !== entry)); input.current?.focus(); }} />
            </li>
          ))}
        </ul>
      )}
      <div className="flex gap-2">
        <Input ref={input} id={`${id}-input`} name="applies_to" value={text} required={entries.length === 0} inputMode="email" autoComplete="off" autoCapitalize="none" spellCheck={false}
          placeholder={t('example.test or person@example.test')} aria-describedby={`${id}-help`}
          onChange={(event) => setText(event.target.value)} onKeyDown={keyDown} />
        <Button type="button" variant="outline" disabled={text.trim() === ''} onClick={() => { add(); input.current?.focus(); }}>{t('Add')}</Button>
      </div>
      <p id={`${id}-help`} className="text-muted-foreground text-xs">
        {t('A domain covers everyone with an address there, but not its subdomains. An email address covers only that one address, and wins over a rule for its domain.')}
      </p>
    </div>
  );
}
