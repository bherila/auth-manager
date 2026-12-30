import { defineConfig } from 'vite';
import laravel from 'laravel-vite-plugin';
import tailwindcss from '@tailwindcss/vite';
import { fileURLToPath, URL } from 'node:url';
import { browserSentences, LOCALES } from './scripts/i18n.mjs';

/** Sends the browser only the sentences its scripts use; the rest of a language file is for the server. */
function browserMessages() {
    return {
        name: 'browser-messages',
        enforce: 'pre',
        transform: {
            filter: { id: /\/lang\/[a-zA-Z_]+\.json$/ },
            handler(code) {
                const used = browserSentences();

                return JSON.stringify(Object.fromEntries(Object.entries(JSON.parse(code)).filter(([sentence]) => used.has(sentence))));
            },
        },
    };
}

export default defineConfig({
    plugins: [
        browserMessages(),
        laravel({
            input: [
                'resources/css/app.css',
                'resources/js/app.js',
                'resources/js/shell.tsx',
                'resources/js/admin-applications.tsx',
                'resources/js/audit-log.tsx',
                'resources/js/admin-federation.tsx',
                'resources/js/login.tsx',
                'resources/js/admin-directory.tsx',
                'resources/js/passkey-management.tsx',
                'resources/js/passkey-offer.tsx',
                'resources/js/account-settings.tsx',
                'resources/js/test-login-confirm.ts',
                ...LOCALES.map((locale) => `resources/js/messages/${locale}.js`),
            ],
            refresh: true,
        }),
        tailwindcss(),
    ],
    resolve: {
        alias: {
            '@': fileURLToPath(new URL('./resources/js', import.meta.url)),
        },
    },
    server: {
        watch: {
            ignored: ['**/storage/framework/views/**'],
        },
    },
});
