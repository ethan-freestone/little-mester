#!/usr/bin/env node
'use strict';

const esbuild = require('esbuild');
const fs = require('fs');
const os = require('os');
const path = require('path');

const root = path.resolve(__dirname, '..');
const entryPoint = path.join(root, 'dist', 'mcp-server.js');
const runtimeAsset = path.resolve(root, '..', 'lib', 'vm', 'little-mester-mcp.cjs');
const checkOnly = process.argv.length === 3 && process.argv[2] === '--check';
if (process.argv.length > 2 && !checkOnly) {
    throw new Error('usage: node scripts/build-runtime.js [--check]');
}

const temporaryDirectory = checkOnly
    ? fs.mkdtempSync(path.join(os.tmpdir(), 'lm-mcp-runtime-check-'))
    : undefined;
const output = checkOnly ? path.join(temporaryDirectory, 'little-mester-mcp.cjs') : runtimeAsset;

try {
    esbuild.buildSync({
        entryPoints: [entryPoint],
        outfile: output,
        bundle: true,
        platform: 'node',
        target: 'node20',
        format: 'cjs',
        minify: true,
        legalComments: 'inline',
        packages: 'bundle',
        sourcemap: false,
        logLevel: 'silent',
    });
    const built = fs.readFileSync(output);
    if (built.length === 0 || built.length > 1024 * 1024) {
        throw new Error('native MCP bundle is empty or exceeds the 1 MiB protected-asset bound');
    }
    if (checkOnly) {
        const committed = fs.readFileSync(runtimeAsset);
        if (!built.equals(committed)) {
            throw new Error('committed native MCP runtime bundle is stale; run npm run build and commit the generated asset');
        }
    } else {
        fs.chmodSync(runtimeAsset, 0o644);
    }
} finally {
    if (temporaryDirectory) fs.rmSync(temporaryDirectory, { recursive: true, force: true });
}
