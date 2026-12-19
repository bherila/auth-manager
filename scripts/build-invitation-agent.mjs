import { build } from 'vite';

// The release contains bootstrap/, but never ships node_modules or a public runner.
await build({
    configFile: false,
    publicDir: false,
    build: {
        ssr: 'scripts/invitation-runner.cjs',
        outDir: 'bootstrap/invitation-agent',
        rollupOptions: { output: { format: 'cjs', entryFileNames: 'runner.cjs', codeSplitting: false } },
    },
    ssr: { noExternal: true },
});
