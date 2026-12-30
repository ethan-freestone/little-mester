import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync, spawnSync } from 'child_process';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { createTicketEngine } from '../src/engine';
import { openAssignedTicketDir, resolveAssignedTicketDir } from '../src/ticket-store';

const RUNTIME_BUNDLE = path.resolve(__dirname, '../../lib/vm/little-mester-mcp.cjs');

function createStore(): string {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'lm-native-mcp-'));
    const store = path.join(root, 'tickets');
    fs.mkdirSync(store, { mode: 0o700 });
    fs.writeFileSync(path.join(store, '_index.json'), JSON.stringify({
        schemaVersion: 1,
        next_number: 1,
        entries: [],
        updated_at: new Date().toISOString(),
    }));
    return store;
}

describe('explicit ticket-store assignment', () => {
    it('accepts only an existing normalized real directory', () => {
        const store = createStore();
        const alias = `${store}-alias`;
        fs.symlinkSync(store, alias);
        try {
            expect(resolveAssignedTicketDir(store)).toBe(store);
            for (const invalid of [undefined, '', 'relative/tickets', `${store}/../tickets`,
                `${store}-missing`, alias]) {
                expect(() => resolveAssignedTicketDir(invalid)).toThrow();
            }
        } finally {
            fs.rmSync(path.dirname(store), { recursive: true, force: true });
            fs.rmSync(alias, { force: true });
        }
    });

    it('rejects an assigned directory without search permission', () => {
        const root = fs.mkdtempSync(path.join(os.tmpdir(), 'lm-native-mcp-search-'));
        const store = path.join(root, 'tickets');
        fs.mkdirSync(store, { mode: 0o700 });
        try {
            const currentUid = typeof process.getuid === 'function' ? process.getuid() : -1;
            if (currentUid === 0) {
                const unprivilegedUid = 65534;
                fs.chmodSync(root, 0o755);
                fs.chownSync(store, unprivilegedUid, unprivilegedUid);
                fs.chmodSync(store, 0o666);
                const helper = path.resolve(__dirname, '../dist/ticket-store.js');
                const source = `const { resolveAssignedTicketDir } = require(${JSON.stringify(helper)});`
                    + ` try { resolveAssignedTicketDir(process.argv[1]); process.exitCode = 2; }`
                    + ` catch (error) { process.exitCode = error.message ===`
                    + ` 'assigned ticket store is inaccessible' ? 0 : 1; }`;
                const child = spawnSync(process.execPath, ['-e', source, store], {
                    uid: unprivilegedUid,
                    gid: unprivilegedUid,
                    encoding: 'utf8',
                    env: { PATH: '/usr/bin:/bin' },
                });
                expect(child.status).toBe(0);
                expect(child.stderr).toBe('');
            } else {
                fs.chmodSync(store, 0o600);
                expect(() => resolveAssignedTicketDir(store))
                    .toThrow('assigned ticket store is inaccessible');
            }
        } finally {
            fs.rmSync(root, { recursive: true, force: true });
        }
    });

    it('pins the opened store identity and refuses a replaced assignment path', () => {
        const store = createStore();
        const assigned = openAssignedTicketDir(store);
        const moved = `${store}-original`;
        try {
            const engine = createTicketEngine({
                ticketDir: assigned.ioPath,
                indexPath: path.join(assigned.ioPath, '_index.json'),
                displayTicketDir: assigned.path,
            });
            expect(engine.ticketDir).toBe(assigned.ioPath);
            expect(engine.indexPath).toBe(path.join(assigned.ioPath, '_index.json'));
            fs.renameSync(store, moved);
            fs.mkdirSync(store, { mode: 0o700 });
            fs.writeFileSync(path.join(store, '_index.json'), JSON.stringify({
                schemaVersion: 1,
                tickets: [],
                updated_at: new Date().toISOString(),
            }));

            expect(() => assigned.assertPathStable()).toThrow(/path is no longer stable/);
            const ticket = engine.create({
                title: 'Pinned directory fixture',
                acceptance_criteria: ['A replacement directory cannot receive this ticket.'],
            });
            expect(ticket.file_path).toBe(path.join(store, 'ticket-001.json'));
            expect(fs.existsSync(path.join(moved, 'ticket-001.json'))).toBe(true);
            expect(fs.existsSync(path.join(store, 'ticket-001.json'))).toBe(false);
        } finally {
            fs.closeSync(assigned.fd);
            fs.rmSync(path.dirname(store), { recursive: true, force: true });
        }
    });
});

describe('compiled native MCP runtime', () => {
    it('connects from an unrelated cwd and uses only its explicit ticket store', async () => {
        const store = createStore();
        const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'lm-native-mcp-cwd-'));
        const client = new Client(
            { name: 'native-runtime-test', version: '1.0.0' },
            { capabilities: {} },
        );
        const transport = new StdioClientTransport({
            command: process.execPath,
            args: [RUNTIME_BUNDLE],
            cwd,
            env: {
                HOME: cwd,
                PATH: '/usr/bin:/bin',
                TICKET_DIR: store,
            },
            stderr: 'pipe',
        });

        try {
            await client.connect(transport);
            const tools = await client.listTools();
            expect(tools.tools.length).toBeGreaterThan(0);
            for (const tool of tools.tools) {
                expect(tool.inputSchema.properties ?? {}).not.toHaveProperty('ticket_dir');
            }

            const created = await client.callTool({
                name: 'mester_tickets_create',
                arguments: {
                    title: 'Disposable bundled-runtime acceptance ticket',
                    acceptance_criteria: ['The ticket is stored in the assigned fixture.'],
                },
            });
            expect(created.isError).not.toBe(true);
            const createdTicket = created.structuredContent as { number: number; area: string };
            expect(createdTicket.area).toBe('');

            const files = fs.readdirSync(store).filter(file => /^ticket-\d+\.json$/.test(file));
            expect(files).toHaveLength(1);
            const ticket = JSON.parse(fs.readFileSync(path.join(store, files[0]), 'utf-8'));
            expect(ticket.title).toBe('Disposable bundled-runtime acceptance ticket');
            const read = await client.callTool({
                name: 'mester_tickets_get',
                arguments: { number: createdTicket.number },
            });
            expect(read.isError).not.toBe(true);
            expect(read.structuredContent).toMatchObject({
                number: createdTicket.number,
                title: 'Disposable bundled-runtime acceptance ticket',
                area: '',
            });
            const updated = await client.callTool({
                name: 'mester_tickets_update',
                arguments: { number: createdTicket.number, title: 'Disposable ticket updated' },
            });
            expect(updated.isError).not.toBe(true);
            expect(updated.structuredContent).toMatchObject({
                number: createdTicket.number,
                title: 'Disposable ticket updated',
                area: '',
            });

            const explicitArea = await client.callTool({
                name: 'mester_tickets_create',
                arguments: {
                    title: 'Disposable explicit-area acceptance ticket',
                    area: 'auth',
                    acceptance_criteria: ['A non-empty area survives the full tool round-trip.'],
                },
            });
            expect(explicitArea.isError).not.toBe(true);
            const explicitTicket = explicitArea.structuredContent as {
                number: number;
                area: string;
            };
            expect(explicitTicket.area).toBe('auth');
            const explicitRead = await client.callTool({
                name: 'mester_tickets_get',
                arguments: { number: explicitTicket.number },
            });
            expect(explicitRead.isError).not.toBe(true);
            expect(explicitRead.structuredContent).toMatchObject({
                number: explicitTicket.number,
                area: 'auth',
            });
            const explicitUpdate = await client.callTool({
                name: 'mester_tickets_update',
                arguments: { number: explicitTicket.number, title: 'Explicit-area ticket updated' },
            });
            expect(explicitUpdate.isError).not.toBe(true);
            expect(explicitUpdate.structuredContent).toMatchObject({
                number: explicitTicket.number,
                title: 'Explicit-area ticket updated',
                area: 'auth',
            });

            const override = await client.callTool({
                name: 'mester_tickets_create',
                arguments: {
                    title: 'Must reject a per-tool path override',
                    acceptance_criteria: ['The rejected call writes nothing.'],
                    ticket_dir: cwd,
                },
            });
            expect(override.isError).toBe(true);
            expect(fs.readdirSync(store).filter(file => /^ticket-\d+\.json$/.test(file)))
                .toHaveLength(2);
        } finally {
            await client.close().catch(() => undefined);
            await transport.close().catch(() => undefined);
            fs.rmSync(path.dirname(store), { recursive: true, force: true });
            fs.rmSync(cwd, { recursive: true, force: true });
        }
    });

    it('refuses ticket symlinks and special files without following or blocking on them', async () => {
        const store = createStore();
        const root = path.dirname(store);
        const outside = path.join(root, 'outside-ticket.json');
        fs.writeFileSync(outside, JSON.stringify({
            number: 1,
            title: 'must not be disclosed',
            area: 'external',
            type: 'feature',
            status: 'draft',
            acceptance_criteria: [{ id: 'AC-1', text: 'fixture', status: 'pending' }],
            tests: { needed: [], created: [], cases: [] },
        }));
        fs.writeFileSync(path.join(store, '_index.json'), JSON.stringify({
            schemaVersion: 1,
            tickets: [{
                number: 1,
                file_path: 'ticket-001.json',
                status: 'draft',
                area: 'external',
            }],
            updated_at: new Date().toISOString(),
        }));
        const ticket = path.join(store, 'ticket-001.json');
        fs.symlinkSync(outside, ticket);
        const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'lm-native-mcp-child-entry-'));
        const client = new Client(
            { name: 'native-runtime-child-entry-test', version: '1.0.0' },
            { capabilities: {} },
        );
        const transport = new StdioClientTransport({
            command: process.execPath,
            args: [RUNTIME_BUNDLE],
            cwd,
            env: { HOME: cwd, PATH: '/usr/bin:/bin', TICKET_DIR: store },
            stderr: 'pipe',
        });

        try {
            await client.connect(transport);
            const symlinkResult = await client.callTool({
                name: 'mester_tickets_get',
                arguments: { number: 1 },
            });
            expect(symlinkResult.isError).toBe(true);
            expect(JSON.stringify(symlinkResult)).not.toContain('must not be disclosed');

            fs.unlinkSync(ticket);
            execFileSync('/usr/bin/mkfifo', ['-m', '600', ticket]);
            const fifoResult = await client.callTool({
                name: 'mester_tickets_get',
                arguments: { number: 1 },
            });
            expect(fifoResult.isError).toBe(true);
            expect(JSON.stringify(fifoResult)).not.toContain('must not be disclosed');
        } finally {
            await client.close().catch(() => undefined);
            await transport.close().catch(() => undefined);
            fs.rmSync(root, { recursive: true, force: true });
            fs.rmSync(cwd, { recursive: true, force: true });
        }
    });

    it('refuses to start without an explicit ticket-store assignment', async () => {
        const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'lm-native-mcp-no-store-'));
        const client = new Client(
            { name: 'native-runtime-no-store-test', version: '1.0.0' },
            { capabilities: {} },
        );
        const transport = new StdioClientTransport({
            command: process.execPath,
            args: [RUNTIME_BUNDLE],
            cwd,
            env: { HOME: cwd, PATH: '/usr/bin:/bin' },
            stderr: 'pipe',
        });

        try {
            await expect(client.connect(transport)).rejects.toThrow();
        } finally {
            await client.close().catch(() => undefined);
            await transport.close().catch(() => undefined);
            fs.rmSync(cwd, { recursive: true, force: true });
        }
    });

    it('rejects a write while another live writer holds the assigned-store lock', async () => {
        const store = createStore();
        const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'lm-native-mcp-overlap-'));
        fs.writeFileSync(path.join(store, '.engine.lock'), JSON.stringify({
            pid: process.pid,
            acquired_at: new Date().toISOString(),
        }));
        const client = new Client(
            { name: 'native-runtime-overlap-test', version: '1.0.0' },
            { capabilities: {} },
        );
        const transport = new StdioClientTransport({
            command: process.execPath,
            args: [RUNTIME_BUNDLE],
            cwd,
            env: { HOME: cwd, PATH: '/usr/bin:/bin', TICKET_DIR: store },
            stderr: 'pipe',
        });

        try {
            await client.connect(transport);
            const result = await client.callTool({
                name: 'mester_tickets_create',
                arguments: {
                    title: 'Overlapping write must be rejected',
                    acceptance_criteria: ['No partial ticket is created.'],
                },
            });
            expect(result.isError).toBe(true);
            expect(fs.readdirSync(store).filter(file => /^ticket-\d+\.json$/.test(file)))
                .toHaveLength(0);
        } finally {
            await client.close().catch(() => undefined);
            await transport.close().catch(() => undefined);
            fs.rmSync(path.dirname(store), { recursive: true, force: true });
            fs.rmSync(cwd, { recursive: true, force: true });
        }
    });

    it('refuses a store pathname replacement instead of redirecting a native tool write', async () => {
        const store = createStore();
        const root = path.dirname(store);
        const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'lm-native-mcp-replaced-'));
        const client = new Client(
            { name: 'native-runtime-replaced-store-test', version: '1.0.0' },
            { capabilities: {} },
        );
        const transport = new StdioClientTransport({
            command: process.execPath,
            args: [RUNTIME_BUNDLE],
            cwd,
            env: { HOME: cwd, PATH: '/usr/bin:/bin', TICKET_DIR: store },
            stderr: 'pipe',
        });

        try {
            await client.connect(transport);
            const moved = `${store}-original`;
            fs.renameSync(store, moved);
            fs.mkdirSync(store, { mode: 0o700 });
            fs.writeFileSync(path.join(store, '_index.json'), JSON.stringify({
                schemaVersion: 1,
                tickets: [],
                updated_at: new Date().toISOString(),
            }));
            const result = await client.callTool({
                name: 'mester_tickets_create',
                arguments: {
                    title: 'Replaced store must refuse',
                    acceptance_criteria: ['No replacement or moved store is modified.'],
                },
            });
            expect(result.isError).toBe(true);
            expect(fs.readdirSync(moved).filter(file => /^ticket-\d+\.json$/.test(file)))
                .toHaveLength(0);
            expect(fs.readdirSync(store).filter(file => /^ticket-\d+\.json$/.test(file)))
                .toHaveLength(0);
        } finally {
            await client.close().catch(() => undefined);
            await transport.close().catch(() => undefined);
            fs.rmSync(root, { recursive: true, force: true });
            fs.rmSync(cwd, { recursive: true, force: true });
        }
    });

    it('preserves ticket and index integrity across two native writer processes', async () => {
        const store = createStore();
        const root = path.dirname(store);
        const clients = [0, 1].map(index => {
            const cwd = fs.mkdtempSync(path.join(os.tmpdir(), `lm-native-mcp-writer-${index}-`));
            const client = new Client(
                { name: `native-runtime-writer-${index}`, version: '1.0.0' },
                { capabilities: {} },
            );
            const transport = new StdioClientTransport({
                command: process.execPath,
                args: [RUNTIME_BUNDLE],
                cwd,
                env: { HOME: cwd, PATH: '/usr/bin:/bin', TICKET_DIR: store },
                stderr: 'pipe',
            });
            return { client, transport, cwd };
        });

        try {
            await Promise.all(clients.map(({ client, transport }) => client.connect(transport)));
            const results = await Promise.all(clients.map(({ client }, index) =>
                client.callTool({
                    name: 'mester_tickets_create',
                    arguments: {
                        title: `Concurrent writer ${index}`,
                        acceptance_criteria: ['Every successful writer is indexed and audited.'],
                    },
                })));
            const successful = results.filter(result => result.isError !== true).length;
            const files = fs.readdirSync(store).filter(file => /^ticket-\d+\.json$/.test(file));
            const index = JSON.parse(fs.readFileSync(path.join(store, '_index.json'), 'utf-8'));
            const audit = JSON.parse(fs.readFileSync(path.join(store, '_audit.json'), 'utf-8'));
            expect(successful).toBeGreaterThan(0);
            expect(files).toHaveLength(successful);
            expect(index.tickets).toHaveLength(successful);
            expect(audit).toHaveLength(successful);
            expect(new Set(index.tickets.map((ticket: { number: number }) => ticket.number)).size)
                .toBe(successful);
        } finally {
            await Promise.all(clients.map(async ({ client, transport, cwd }) => {
                await client.close().catch(() => undefined);
                await transport.close().catch(() => undefined);
                fs.rmSync(cwd, { recursive: true, force: true });
            }));
            fs.rmSync(root, { recursive: true, force: true });
        }
    });
});
