// One invocation, one disposable QuickJS runtime. Never evaluate guest source in Node.
const fs = require('node:fs');
const { newQuickJSWASMModuleFromVariant, newVariant } = require('quickjs-emscripten-core');
const variant = require('@jitl/quickjs-singlefile-cjs-release-sync').default;

function receive() {
    const parts = [];
    let length = 0;
    while (length < 524288) {
        const chunk = Buffer.alloc(8192);
        const n = fs.readSync(0, chunk, 0, chunk.length, null);
        if (!n) throw Error();
        length += n;
        parts.push(chunk.subarray(0, n));
        if (chunk[n - 1] === 10) return Buffer.concat(parts).toString('utf8');
    }
    throw Error();
}

async function main() {
    const { code, catalog, management } = JSON.parse(receive());
    // The engine's own limit counts allocations rather than bytes on this build. The cap that holds
    // is the WebAssembly memory: 32 MiB in total, including the 16 MiB the engine starts with.
    const wasmMemory = new WebAssembly.Memory({ initial: 256, maximum: 512 });
    const module = await newQuickJSWASMModuleFromVariant(newVariant(variant, { wasmMemory }));
    const runtime = module.newRuntime();
    runtime.setMemoryLimit(16 * 1024 * 1024);
    runtime.setMaxStackSize(256 * 1024);
    let budget = 1000;
    runtime.setInterruptHandler(() => --budget < 0);
    const vm = runtime.newContext();
    if (!catalog) {
        const rpc = vm.newFunction('dispatch', (input) => {
            if (vm.typeof(input) !== 'string') throw Error();
            const message = vm.getString(input);
            if (message.length > 16384) throw Error();
            fs.writeSync(1, JSON.stringify({ call: message }) + '\n');
            return vm.newString(receive());
        });
        vm.setProp(vm.global, 'dispatch', rpc);
        rpc.dispose();
    }
    // JSON is the only data type crossing the runtime boundary.
    const init = catalog ? 'const operations = ' + JSON.stringify(catalog) :
        'const ' + (management ? 'management' : 'invitations') + ' = {call: (name, args = {}) => JSON.parse(dispatch(JSON.stringify([name, args])))}';
    const result = vm.evalCode(init + ';\n(async () => JSON.stringify(await (' + code + '\n)()))()', 'program.js', { type: 'global' });
    if (result.error || runtime.executePendingJobs(256).error) throw Error();
    const state = vm.getPromiseState(result.value);
    if (state.type !== 'fulfilled' || vm.typeof(state.value) !== 'string') throw Error();
    const json = vm.getString(state.value);
    if (Buffer.byteLength(json) > 65536) throw Error();
    fs.writeSync(1, JSON.stringify({ result: json }) + '\n');
}
main().catch(() => { process.exitCode = 1; });
