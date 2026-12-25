import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../..', import.meta.url));

test('selections take the site color, not the theme colors of buttons', () => {
    const found = [];
    for (const directory of ['resources/js', 'resources/views']) {
        for (const entry of readdirSync(join(root, directory), { recursive: true, withFileTypes: true })) {
            const path = join(entry.parentPath, entry.name).slice(root.length);
            // Buttons and fields keep the theme's own colors (docs/deployment-branding.md, "Site color").
            if (!entry.isFile() || !/\.(tsx|blade\.php)$/.test(entry.name) || path.includes('components/ui/')) continue;
            for (const [name] of readFileSync(join(root, path), 'utf8').matchAll(/[\w:[\]-]*(?:bg-accent|border-primary)\b[\w/]*/g)) found.push(`${path}: ${name}`);
        }
    }
    assert.deepEqual(found, [], 'use the pick-row class or a ui- color');
});
