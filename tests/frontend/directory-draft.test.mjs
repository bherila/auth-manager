import assert from 'node:assert/strict';
import { test } from 'node:test';

import { directoryDraft } from '../../resources/js/admin-directory/draft.ts';

test('a draft keeps what was typed and staged for a person and for a new account', () => {
    const person = { userId: 7, email: 'changed@example.test', groups: { 3: true }, clients: { 'client-a': true, 'client-b': false } };
    const created = { name: 'New Person', email: 'new@example.test', enabled: false, clientIds: ['client-a'] };

    assert.deepEqual(directoryDraft({ person, created }), { person, created });
    assert.deepEqual(directoryDraft({ person }), { person, created: undefined });
});

test('a draft never carries a password, whatever was put in storage', () => {
    const restored = directoryDraft({
        person: { userId: 7, email: 'changed@example.test', groups: {}, clients: {}, password: 'typed', passwordConfirmation: 'typed' },
        created: { name: 'New Person', email: 'new@example.test', enabled: true, clientIds: [], password: 'typed', password_confirmation: 'typed' },
        password: 'typed',
    });

    assert.equal(JSON.stringify(restored).includes('typed'), false);
    assert.deepEqual(Object.keys(restored.person), ['userId', 'email', 'groups', 'clients']);
    assert.deepEqual(Object.keys(restored.created), ['name', 'email', 'enabled', 'clientIds']);
});

test('a malformed or empty draft restores nothing', () => {
    for (const stored of [null, undefined, 'text', {}, { person: { userId: '7', email: 'a@example.test', groups: {}, clients: {} } },
        { person: { userId: 7, email: 'a@example.test', groups: { 3: 'yes' }, clients: {} } }, { created: { name: 'N', email: 'e', enabled: 'yes', clientIds: [] } },
        { created: { name: 'N', email: 'e', enabled: true, clientIds: [1] } }]) {
        assert.equal(directoryDraft(stored), null);
    }
});
