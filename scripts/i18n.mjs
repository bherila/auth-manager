/**
 * What the interface says, read from the source (docs/localization.md). The build uses it to send
 * a page only the sentences its scripts use, and tests/frontend/translations.test.mjs to check
 * that every language has exactly the sentences in use.
 *
 *   node scripts/i18n.mjs          what each language lacks, or has and no longer needs
 *   node scripts/i18n.mjs --keys   every sentence in use, as JSON
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseSync, Visitor } from 'vite';

const ROOT = fileURLToPath(new URL('..', import.meta.url));

export const LOCALES = ['es', 'fr', 'zh_Hans', 'zh_Hant'];

/** Sentences the framework's own error pages look up. */
const FRAMEWORK = ['Forbidden', 'Not Found', 'Page Expired', 'Payment Required', 'Server Error', 'Service Unavailable', 'Too Many Requests', 'Unauthorized'];

function files(directory, extension) {
    return readdirSync(join(ROOT, directory), { recursive: true, withFileTypes: true })
        .filter((entry) => entry.isFile() && extension.test(entry.name))
        .map((entry) => join(entry.parentPath, entry.name));
}

const PHP_STRING = /'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"/y;

function phpString(source, at) {
    PHP_STRING.lastIndex = at;
    const match = PHP_STRING.exec(source);
    if (!match) return null;

    return { value: match[1] === undefined ? match[2].replace(/\\(["\\$])/g, '$1') : match[1].replace(/\\(['\\])/g, '$1'), end: PHP_STRING.lastIndex };
}

/** Calls such as `__('…')`, and the sentences of a declaration whose comment says `@i18n`. */
export function phpSentences(source) {
    const found = [];
    for (const call of source.matchAll(/(?:\b__|\btrans_choice|\bRichText::of|@lang)\(\s*/g)) {
        const literal = phpString(source, call.index + call[0].length);
        if (literal) found.push(literal.value);
    }
    for (const marker of source.matchAll(/@i18n\b/g)) {
        const start = source.indexOf('*/', marker.index) + 2;
        const end = start + source.slice(start).search(/;|,\n/);
        const block = source.slice(start, Math.max(end, start + closing(source.slice(start))));
        for (let at = 0; at < block.length; at++) {
            if (block[at] !== "'" && block[at] !== '"') continue;
            const literal = phpString(block, at);
            if (!literal) continue;
            if (/^[A-Z]/.test(literal.value)) found.push(literal.value);
            at = literal.end - 1;
        }
    }

    return found;
}

/** Where the array or body a declaration opens is closed again; 0 when it opens none. */
function closing(text) {
    const opened = /^[^;,]*?[[{](?=\s*\n)/.exec(text);
    if (!opened) return 0;
    const indent = /^( *)\S.*$/m.exec(text)?.[1] ?? '';
    const close = new RegExp(`^${indent}[\\]}]`, 'm').exec(text.slice(opened[0].length));

    return close ? opened[0].length + close.index : 0;
}

/** First arguments of `t()`, `tn()`, `tx()` and `msg()`, including both sides of a condition. */
export function scriptSentences(source, name) {
    const found = [];
    const at = { t: 0, tx: 0, msg: 0, tn: 1 };
    const literal = (node) => {
        if (node?.type === 'Literal' && typeof node.value === 'string') found.push(node.value);
        if (node?.type === 'ConditionalExpression') {
            literal(node.consequent);
            literal(node.alternate);
        }
    };
    const parsed = parseSync(name, source);
    if (parsed.errors.length > 0) throw new Error(`${name}: ${parsed.errors[0].message}`);
    new Visitor({
        CallExpression(node) {
            if (node.callee.type === 'Identifier' && Object.hasOwn(at, node.callee.name)) literal(node.arguments[at[node.callee.name]]);
        },
    }).visit(parsed.program);

    return found;
}

function collect(paths, read) {
    const used = new Map();
    for (const path of paths) {
        for (const sentence of read(readFileSync(path, 'utf8'), path)) {
            used.set(sentence, [...(used.get(sentence) ?? []), relative(ROOT, path)]);
        }
    }

    return used;
}

/** Sentence => the files that use it. */
export function serverSentences() {
    const used = collect([...files('app', /\.php$/), ...files('routes', /\.php$/), ...files('resources/views', /\.blade\.php$/)], phpSentences);
    for (const sentence of FRAMEWORK) used.set(sentence, [...(used.get(sentence) ?? []), 'laravel/framework']);

    return used;
}

/** Sentence => the files that use it, for what runs in the browser. */
export function browserSentences() {
    return collect(files('resources/js', /(?<!\.d)\.tsx?$/), scriptSentences);
}

export function catalog(locale) {
    return JSON.parse(readFileSync(join(ROOT, 'resources/lang', `${locale}.json`), 'utf8'));
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
    const used = new Map([...serverSentences(), ...browserSentences()]);
    if (process.argv.includes('--keys')) {
        console.log(JSON.stringify([...used.keys()].sort(), null, 2));
    } else {
        for (const locale of LOCALES) {
            const translated = catalog(locale);
            const missing = [...used.keys()].filter((key) => !Object.hasOwn(translated, key));
            const unused = Object.keys(translated).filter((key) => !used.has(key));
            console.log(`${locale}: ${missing.length} missing, ${unused.length} unused`);
            for (const key of missing) console.log(`  missing: ${key}  (${used.get(key)[0]})`);
            for (const key of unused) console.log(`  unused: ${key}`);
            if (missing.length + unused.length > 0) process.exitCode = 1;
        }
    }
}
