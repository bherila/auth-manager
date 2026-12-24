import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { parseSync, Visitor } from 'vite';
import { browserSentences, catalog, LOCALES, serverSentences } from '../../scripts/i18n.mjs';

const root = fileURLToPath(new URL('../..', import.meta.url));
const used = new Map([...serverSentences(), ...browserSentences()]);
const placeholders = (text) => [...new Set([...text.matchAll(/:([a-z][a-z_]*)/g)].map((match) => match[1]))].sort();
const files = (directory, extension) =>
    readdirSync(join(root, directory), { recursive: true, withFileTypes: true })
        .filter((entry) => entry.isFile() && entry.name.endsWith(extension))
        .map((entry) => join(entry.parentPath, entry.name));

for (const locale of LOCALES) {
    test(`${locale} has every sentence in use, and no other`, () => {
        const translated = catalog(locale);
        assert.deepEqual(
            [...used].filter(([sentence]) => !Object.hasOwn(translated, sentence)).map(([sentence, where]) => `${sentence} (${where[0]})`),
            [],
            'missing: add them to resources/lang/ (docs/localization.md)',
        );
        assert.deepEqual(Object.keys(translated).filter((sentence) => !used.has(sentence)), [], 'no longer used: remove them');
    });

    test(`${locale} keeps the placeholders and plural forms`, () => {
        for (const [sentence, translation] of Object.entries(catalog(locale))) {
            assert.ok(typeof translation === 'string' && translation.trim() !== '', `empty: ${sentence}`);
            const forms = translation.split('|');
            // Chinese has one form for every number.
            assert.equal(forms.length, locale.startsWith('zh') ? 1 : sentence.split('|').length, `plural forms: ${sentence}`);
            assert.deepEqual(placeholders(forms.at(-1)), placeholders(sentence.split('|').at(-1)), sentence);
            // A singular may leave the number out ("the application"), but not name anything new.
            for (const name of placeholders(forms[0])) assert.ok(placeholders(sentence).includes(name), `:${name} in ${sentence}`);
        }
    });
}

test('no page has text that skips translation', () => {
    const words = /[A-Za-z]{2}/;
    // What someone runs, and examples of what they would type.
    const example = /^(?:example-app|ABC-DEF-GHJ|\S*\bexample\.(?:test|org|net)\S*)$/;
    const literal = { test: (text) => /^php artisan [a-z:-]+$/.test(text) || text.trim().split(/[\s,]+/).every((part) => example.test(part)) };
    const found = [];
    for (const path of files('resources/js', '.tsx')) {
        const note = (text) => words.test(text) && !literal.test(text.trim()) && found.push(`${path.slice(root.length)}: ${text.trim()}`);
        new Visitor({
            JSXText: (node) => note(node.value),
            JSXAttribute(node) {
                if (/^(aria-label|title|placeholder|alt|label)$/.test(node.name.name) && node.value?.type === 'Literal') note(node.value.value);
            },
        }).visit(parseSync(path, readFileSync(path, 'utf8')).program);
    }
    for (const path of files('resources/views', '.blade.php')) {
        const page = readFileSync(path, 'utf8')
            .replace(/\{\{--.*?--\}\}|@php\b(?!\().*?@endphp|<(script|style)\b.*?<\/\1>|\{\{.*?\}\}|\{!!.*?!!\}/gs, ' ')
            .replace(/<!--.*?-->|<!doctype[^>]*>/gis, ' ')
            .replace(/\s:[\w-]+="[^"]*"/g, ' ')
            // A directive and its arguments, with three levels of brackets.
            .replace(/@\w+(\s*\((?:[^()]|\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))*\))?/gs, ' ');
        for (const [, name, text] of page.matchAll(/\s(aria-label|title|placeholder|alt)="([^"]*)"/g)) if (words.test(text) && !literal.test(text)) found.push(`${path.slice(root.length)}: ${name} ${text}`);
        const text = page.replace(/<(?:[^<>"]|"[^"]*")*>/g, '\n');
        for (const line of text.split('\n')) if (words.test(line) && !literal.test(line.trim())) found.push(`${path.slice(root.length)}: ${line.trim()}`);
    }
    assert.deepEqual(found, []);
});
