import { defineConfig } from 'vite';
import laravel from 'laravel-vite-plugin';
import tailwindcss from '@tailwindcss/vite';
import { fileURLToPath, URL } from 'node:url';

export default defineConfig({
    plugins: [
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
                'resources/js/account-settings.tsx',
                'resources/js/test-login-confirm.ts',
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
