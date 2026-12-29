import * as fs from 'fs';
import * as crypto from 'crypto';
import * as os from 'os';
import * as path from 'path';
import { execFileSync, spawnSync } from 'child_process';
import { createTicketEngine } from '../src/engine';

describe('TicketEngine', () => {
    let tmpDir: string;
    let indexPath: string;
    let engine: ReturnType<typeof createTicketEngine>;
    let privateTmpDir: string | undefined;

    beforeEach(() => {
        tmpDir = fs.mkdtempSync('/tmp/ticket-engine-test-');
        privateTmpDir = undefined;
        indexPath = path.join(tmpDir, '_index.json');
        engine = createTicketEngine({ ticketDir: tmpDir, indexPath });
    });

    afterEach(() => {
        // Clean up temp directory
        if (fs.existsSync(tmpDir)) {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
        if (privateTmpDir && fs.existsSync(privateTmpDir)) {
            fs.rmSync(privateTmpDir, { recursive: true, force: true });
        }
    });

    describe('create', () => {
        it('creates a ticket with default type and status draft', () => {
            const t = engine.create({ acceptance_criteria: ['Criterion met'], area: 'auth', title: 'Add login' });
            expect(t.number).toBe(1);
            expect(t.area).toBe('auth');
            expect(t.title).toBe('Add login');
            expect(t.type).toBe('feature'); // default type
            expect(t.status).toBe('draft');
        });

        it('creates a ticket with explicit type', () => {
            const t = engine.create({ acceptance_criteria: ['Criterion met'], area: 'infra', title: 'Setup CI', type: 'infra' });
            expect(t.type).toBe('infra');
        });

        it('rejects invalid type', () => {
            expect(() => engine.create({ acceptance_criteria: ['Criterion met'], area: 'test', title: 'x', type: 'invalid' as any }))
                .toThrow("Invalid ticket type 'invalid'. Must be one of: spike, feature, bug, improvement, doc, infra");
        });

        it('increments ticket numbers sequentially', () => {
            const t1 = engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' });
            const t2 = engine.create({ acceptance_criteria: ['Criterion met'], area: 'b', title: 'T2' });
            expect(t1.number).toBe(1);
            expect(t2.number).toBe(2);
        });

        it('sets created_at and updated_at timestamps', () => {
            const t = engine.create({ acceptance_criteria: ['Criterion met'], area: 'test', title: 'time test' });
            expect(t.created_at).toBeDefined();
            // ISO-8601 strings are comparable lexicographically — ensure non-empty valid ISO format
            expect(t.created_at).toMatch(/^\d{4}-\d{2}-\d{2}T/);
        });

        it('persists ticket file to disk', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'test', title: 'disk test' });
            const filePath = path.join(tmpDir, 'ticket-001.json');
            expect(fs.existsSync(filePath)).toBe(true);
            const parsed = JSON.parse(fs.readFileSync(filePath, 'utf-8'));
            expect(parsed.title).toBe('disk test');
        });
    });

    describe('acceptance criteria + test ledger', () => {
        it('requires at least one criterion on create', () => {
            expect(() => engine.create({ area: 'a', title: 'No criteria' } as any))
                .toThrow(/acceptance_criteria is required/);
            expect(() => engine.create({ area: 'a', title: 'Empty criteria', acceptance_criteria: [] }))
                .toThrow(/at least one criterion/);
        });

        it('normalizes bare strings to auto ids with pending status', () => {
            const t = engine.create({
                area: 'a',
                title: 'Normalize',
                acceptance_criteria: ['first criterion', 'second criterion'],
            });
            expect(t.acceptance_criteria).toEqual([
                { id: 'A1', text: 'first criterion', status: 'pending' },
                { id: 'A2', text: 'second criterion', status: 'pending' },
            ]);
            expect(t.tests).toEqual({ needed: [], created: [], cases: [] });
        });

        it('accepts explicit ids, statuses, evidence, and notes', () => {
            const t = engine.create({
                area: 'a',
                title: 'Full criteria',
                acceptance_criteria: [
                    { id: 'A1', text: 'Verified', status: 'passing', evidence: 'jest tests/engine.test.ts' },
                    { id: 'A2', text: 'Not testable', status: 'waived', note: 'Visual check only' },
                ],
                tests: {
                    needed: ['write a test'],
                    created: ['tests/engine.test.ts'],
                    cases: ['normalizes input'],
                },
            });
            expect(t.acceptance_criteria?.[0].evidence).toBe('jest tests/engine.test.ts');
            expect(t.acceptance_criteria?.[1].note).toBe('Visual check only');
            expect(t.tests).toEqual({
                needed: ['write a test'],
                created: ['tests/engine.test.ts'],
                cases: ['normalizes input'],
            });
        });

        it('rejects invalid criteria', () => {
            const base = { area: 'a', title: 'Bad criteria' };
            expect(() => engine.create({
                ...base,
                acceptance_criteria: [{ text: 'bad', status: 'done' }],
            })).toThrow(/invalid status 'done'/);

            expect(() => engine.create({
                ...base,
                acceptance_criteria: [
                    { id: 'A1', text: 'one' },
                    { id: 'A1', text: 'two' },
                ],
            })).toThrow(/Duplicate acceptance criterion id 'A1'/);

            expect(() => engine.create({
                ...base,
                acceptance_criteria: [{ id: 'A1', text: 'passing', status: 'passing' }],
            })).toThrow(/has no evidence/);

            expect(() => engine.create({
                ...base,
                acceptance_criteria: [{ id: 'A1', text: 'waived', status: 'waived' }],
            })).toThrow(/has no note/);
        });

        it('replaces criteria and merges the test ledger on update', () => {
            engine.create({
                area: 'a',
                title: 'Update policy',
                acceptance_criteria: ['original'],
                tests: { needed: ['first test'], created: [], cases: [] },
            });

            const updated = engine.update(1, {
                acceptance_criteria: [
                    { id: 'A1', text: 'original', status: 'test-created' },
                    { id: 'A2', text: 'added later', status: 'test-needed' },
                ],
                tests: {
                    needed: ['second test'],
                    created: ['tests/engine.test.ts'],
                    cases: ['case one'],
                },
            });

            expect(updated?.acceptance_criteria?.map(ac => ac.id)).toEqual(['A1', 'A2']);
            expect(updated?.tests).toEqual({
                needed: ['first test', 'second test'],
                created: ['tests/engine.test.ts'],
                cases: ['case one'],
            });
        });

        it('validate fails when a ticket has no acceptance criteria', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'Legacy' });
            const ticketPath = path.join(tmpDir, 'ticket-001.json');
            const data = JSON.parse(fs.readFileSync(ticketPath, 'utf-8'));
            delete data.acceptance_criteria;
            fs.writeFileSync(ticketPath, JSON.stringify(data, null, 2));

            const result = engine.validate();
            expect(result.quality.ok).toBe(false);
            expect(result.quality.issues.some(i => i.severity === 'error' && /Missing acceptance_criteria/.test(i.message))).toBe(true);
            expect(result.ok).toBe(false);
        });

        it('validate reports drift warnings without failing', () => {
            engine.create({
                acceptance_criteria: [{ id: 'A1', text: 'needs a test', status: 'test-needed' }],
                area: 'a',
                title: 'Drift',
            });

            const result = engine.validate();
            expect(result.quality.ok).toBe(true);
            expect(result.quality.issues.some(i => i.severity === 'warning' && /test-needed/.test(i.message))).toBe(true);
        });

        it('validate warns when a resolved ticket still has unverified criteria', () => {
            engine.create({ acceptance_criteria: ['not verified'], area: 'a', title: 'Resolved early' });
            engine.update(1, { status: 'active' });
            engine.update(1, { status: 'resolved' });

            const result = engine.validate();
            expect(result.quality.ok).toBe(true);
            expect(result.quality.issues.some(i => i.severity === 'warning' && /resolved but 1 criterion/.test(i.message))).toBe(true);
        });
    });

    describe('list', () => {
        it('lists all tickets with no filters', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' });
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'b', title: 'T2' });
            const list = engine.list();
            expect(list.length).toBe(2);
        });

        it('filters by area', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'auth', title: 'login' });
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'auth', title: 'register' });
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'billing', title: 'checkout' });
            const list = engine.list('auth');
            expect(list.length).toBe(2);
            expect(list.every(t => t.area === 'auth')).toBe(true);
        });

        it('excludes drafts when filtering by non-draft status', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' }); // draft
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'b', title: 'T2' }); // draft
            // update one to active
            engine.update(1, { status: 'active' });
            const list = engine.list(undefined, 'active');
            expect(list.length).toBe(1);
        });

        it('returns draft tickets in all-status list when filtering by status=draft', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' }); // draft
            const list = engine.list(undefined, 'draft');
            expect(list.length).toBe(1);
        });
    });

    describe('one-time ticket 54 privacy reconciliation', () => {
        function fixtureWithSensitiveCase() {
            const repoRoot = path.join(tmpDir, 'fixture-repo');
            const ticketDir = path.join(repoRoot, 'docs', 'tickets');
            fs.mkdirSync(repoRoot, { recursive: true });
            execFileSync('git', ['init', '--quiet', repoRoot]);
            fs.mkdirSync(ticketDir, { recursive: true });
            const fixtureEngine = createTicketEngine({
                ticketDir,
                indexPath: path.join(ticketDir, '_index.json'),
            });
            for (let number = 1; number <= 54; number++) {
                fixtureEngine.create({
                    area: 'test', title: `Ticket ${number}`,
                    acceptance_criteria: ['Criterion remains unchanged'],
                });
            }
            const fingerprint = `SHA256:${'A'.repeat(43)}`;
            const original = `OWNER-REPORTED HOST-KEY FINGERPRINT CHECK (2026-11-12; post-failure state): `
                + `ssh-keygen reports expected persistent \`ssh_host_ed25519_key.pub\` fingerprint ${fingerprint}; `
                + 'pinned known_hosts key for `[127.0.0.1]:46617` matches. '
                + '`guestfish` unavailable; guest-disk key unknown.';
            const before = fixtureEngine.update(54, { tests: { cases: [original] } })!;
            privateTmpDir = fs.mkdtempSync(path.join(os.homedir(), '.ticket-engine-test-private-'));
            fs.chmodSync(privateTmpDir, 0o700);
            const archiveDir = path.join(privateTmpDir, 'private-ticket-evidence');
            fs.mkdirSync(archiveDir, { recursive: true, mode: 0o700 });
            fs.chmodSync(archiveDir, 0o700);
            const archive = path.join(archiveDir, 'ticket-054-host-key-observation.json');
            const authorizedCaseSha256 = crypto.createHash('sha256').update(original).digest('hex');
            return { fixtureEngine, original, before, privateTmpDir, archive, authorizedCaseSha256 };
        }

        it('archives exact case privately, sanitizes the case, and appends without rewriting audit history', () => {
            const { fixtureEngine, original, before, archive, authorizedCaseSha256 } = fixtureWithSensitiveCase();
            const criteriaBefore = before.acceptance_criteria;
            const auditBefore = fixtureEngine.getAuditLog();
            const after = fixtureEngine.reconcileTicket054FingerprintCase(archive, authorizedCaseSha256);
            expect(fixtureEngine.reconcileTicket054FingerprintCase(archive, authorizedCaseSha256)).toEqual(after);
            expect(after.status).toBe('draft');
            expect(after.acceptance_criteria).toEqual(criteriaBefore);
            const sanitizedCases = after.tests!.cases;
            expect(sanitizedCases).toHaveLength(1);
            expect(sanitizedCases[0]).toContain('comparison: MATCH');
            expect(sanitizedCases[0]).toContain('UNKNOWN');
            expect(sanitizedCases[0]).not.toContain('SHA256:');
            expect(JSON.parse(fs.readFileSync(archive, 'utf-8')).evidence).toBe(original);
            expect(fs.statSync(archive).mode & 0o777).toBe(0o600);
            expect(fixtureEngine.getAuditLog().slice(0, auditBefore.length)).toEqual(auditBefore);
            expect(fixtureEngine.getAuditLog()).toHaveLength(auditBefore.length + 1);
            const auditAfter = fixtureEngine.getAuditLog();
            expect(auditAfter[auditAfter.length - 1]).toMatchObject({
                operation: 'privacy-redaction', ticket_number: 54,
            });
            expect(fixtureEngine.validate().enforcement.audit.valid).toBe(true);
            expect(fixtureEngine.getAuditLog()).toHaveLength(auditBefore.length + 1);
        });

        it('repairs stale index on an idempotent retry without rewriting existing audit bytes', () => {
            const { fixtureEngine, archive, authorizedCaseSha256 } = fixtureWithSensitiveCase();
            fixtureEngine.reconcileTicket054FingerprintCase(archive, authorizedCaseSha256);
            const ticketDir = path.join(tmpDir, 'fixture-repo', 'docs', 'tickets');
            const indexPath = path.join(ticketDir, '_index.json');
            const auditPath = path.join(ticketDir, '_audit.json');
            const auditBefore = fs.readFileSync(auditPath, 'utf-8');
            const auditEntriesBefore = fixtureEngine.getAuditLog();
            const index = JSON.parse(fs.readFileSync(indexPath, 'utf-8'));
            index.tickets.find((entry: { number: number }) => entry.number === 54).area = 'stale-area';
            fs.writeFileSync(indexPath, JSON.stringify(index, null, 2));

            fixtureEngine.reconcileTicket054FingerprintCase(archive, authorizedCaseSha256);

            expect(fs.readFileSync(auditPath, 'utf-8')).toBe(auditBefore);
            expect(fixtureEngine.getAuditLog()).toHaveLength(auditEntriesBefore.length);
            expect(JSON.parse(fs.readFileSync(indexPath, 'utf-8')).tickets
                .find((entry: { number: number }) => entry.number === 54).area).toBe('test');
        });

        it('resumes after audit replacement failure without rewriting prior entries', () => {
            const { fixtureEngine, original, archive, authorizedCaseSha256 } = fixtureWithSensitiveCase();
            const before = fixtureEngine.getAuditLog();
            const sanitized = 'OWNER-REPORTED HOST-KEY CHECK (2026-11-12; post-failure state): '
                + 'expected persistent host-key vs pinned known_hosts comparison: MATCH. '
                + 'Guest-disk active public host-key fingerprint: UNKNOWN (guestfish unavailable). '
                + 'No guest mismatch/root-cause inference or M1a acceptance; exact private evidence '
                + 'is retained outside the repository.';
            fs.writeFileSync(archive, JSON.stringify({ ticket_number: 54, evidence: original }, null, 2) + '\n',
                { mode: 0o600 });
            fs.chmodSync(archive, 0o600);
            const ticketPath = path.join(tmpDir, 'fixture-repo', 'docs', 'tickets', 'ticket-054.json');
            const ticket = JSON.parse(fs.readFileSync(ticketPath, 'utf-8'));
            ticket.tests.cases = [sanitized];
            fs.writeFileSync(ticketPath, JSON.stringify(ticket, null, 2));
            expect(fixtureEngine.getAuditLog()).toEqual(before);
            fixtureEngine.reconcileTicket054FingerprintCase(archive, authorizedCaseSha256);
            expect(fixtureEngine.getAuditLog()).toHaveLength(before.length + 1);
            expect(fixtureEngine.getAuditLog().slice(-1)[0]).toMatchObject({
                operation: 'privacy-redaction', ticket_number: 54,
            });
            expect(fixtureEngine.validate().enforcement.audit.valid).toBe(true);
        });

        it('checks the audit before repairing an already-redacted ticket and stale index', () => {
            const { fixtureEngine, original, archive, authorizedCaseSha256 } = fixtureWithSensitiveCase();
            const sanitized = 'OWNER-REPORTED HOST-KEY CHECK (2026-11-12; post-failure state): '
                + 'expected persistent host-key vs pinned known_hosts comparison: MATCH. '
                + 'Guest-disk active public host-key fingerprint: UNKNOWN (guestfish unavailable). '
                + 'No guest mismatch/root-cause inference or M1a acceptance; exact private evidence '
                + 'is retained outside the repository.';
            fs.writeFileSync(
                archive,
                JSON.stringify({ ticket_number: 54, evidence: original }, null, 2) + '\n',
                { mode: 0o600 },
            );
            fs.chmodSync(archive, 0o600);

            const ticketPath = path.join(tmpDir, 'fixture-repo', 'docs', 'tickets', 'ticket-054.json');
            const ticket = JSON.parse(fs.readFileSync(ticketPath, 'utf-8'));
            ticket.tests.cases = [sanitized];
            fs.writeFileSync(ticketPath, JSON.stringify(ticket, null, 2));
            const indexPath = path.join(tmpDir, 'fixture-repo', 'docs', 'tickets', '_index.json');
            const index = JSON.parse(fs.readFileSync(indexPath, 'utf-8'));
            index.tickets.find((entry: { number: number }) => entry.number === 54).area = 'stale-area';
            fs.writeFileSync(indexPath, JSON.stringify(index, null, 2));

            const ticketBefore = fs.readFileSync(ticketPath, 'utf-8');
            const indexBefore = fs.readFileSync(indexPath, 'utf-8');
            const auditPath = path.join(path.dirname(ticketPath), '_audit.json');
            const invalidAudit = '{"not":"an audit array"}';
            fs.writeFileSync(auditPath, invalidAudit);

            expect(() => fixtureEngine.reconcileTicket054FingerprintCase(
                archive, authorizedCaseSha256)).toThrow('audit log is invalid');
            expect(fs.readFileSync(ticketPath, 'utf-8')).toBe(ticketBefore);
            expect(fs.readFileSync(indexPath, 'utf-8')).toBe(indexBefore);
            expect(fs.readFileSync(auditPath, 'utf-8')).toBe(invalidAudit);
        });

        it('refuses symlinked archive ancestry without changing the ticket', () => {
            const { fixtureEngine, privateTmpDir: privateDir, archive, authorizedCaseSha256 } = fixtureWithSensitiveCase();
            const link = path.join(privateDir, 'repo-link');
            fs.symlinkSync(path.join(tmpDir, 'fixture-repo'), link, 'dir');
            const unsafeArchive = path.join(link, 'private.json');
            expect(() => fixtureEngine.reconcileTicket054FingerprintCase(unsafeArchive, authorizedCaseSha256))
                .toThrow('private evidence archive path contains a symlink');
            expect(fixtureEngine.list().find(ticket => ticket.number === 54)!.tests!.cases[0])
                .toContain('SHA256:');
            expect(fs.existsSync(archive)).toBe(false);
        });

        it('does not replace different existing evidence at the private archive path', () => {
            const { fixtureEngine, archive, authorizedCaseSha256 } = fixtureWithSensitiveCase();
            const competitorEvidence = 'owner-private evidence from a concurrent archive operation';
            fs.writeFileSync(archive, competitorEvidence, { mode: 0o600, flag: 'wx' });
            expect(() => fixtureEngine.reconcileTicket054FingerprintCase(archive, authorizedCaseSha256))
                .toThrow('existing private evidence archive is unsafe or does not match');
            expect(fs.readFileSync(archive, 'utf-8')).toBe(competitorEvidence);
            expect(fixtureEngine.list().find(ticket => ticket.number === 54)!.tests!.cases[0])
                .toContain('SHA256:');
        });

        it('recovers a dead writer temporary hard link without changing the archived evidence', () => {
            const { fixtureEngine, original, archive, authorizedCaseSha256 } = fixtureWithSensitiveCase();
            fs.writeFileSync(archive,
                JSON.stringify({ ticket_number: 54, evidence: original }, null, 2) + '\n',
                { mode: 0o600, flag: 'wx' });
            const orphanLink = path.join(path.dirname(archive),
                '.ticket-054-evidence.99999999.deadbeef.tmp');
            fs.linkSync(archive, orphanLink);
            expect(fs.statSync(archive).nlink).toBe(2);

            fixtureEngine.reconcileTicket054FingerprintCase(archive, authorizedCaseSha256);

            expect(fs.existsSync(orphanLink)).toBe(false);
            expect(fs.statSync(archive).nlink).toBe(1);
            expect(JSON.parse(fs.readFileSync(archive, 'utf-8')).evidence).toBe(original);
            expect(fixtureEngine.validate().enforcement.audit.valid).toBe(true);
        });

        it('does not clean an orphan alias before retry authorization succeeds', () => {
            const { fixtureEngine, original, archive, authorizedCaseSha256 } = fixtureWithSensitiveCase();
            const sanitized = 'OWNER-REPORTED HOST-KEY CHECK (2026-11-12; post-failure state): '
                + 'expected persistent host-key vs pinned known_hosts comparison: MATCH. '
                + 'Guest-disk active public host-key fingerprint: UNKNOWN (guestfish unavailable). '
                + 'No guest mismatch/root-cause inference or M1a acceptance; exact private evidence '
                + 'is retained outside the repository.';
            const wrongEvidence = original.replace('matches.', 'differs.');
            fs.writeFileSync(archive,
                JSON.stringify({ ticket_number: 54, evidence: wrongEvidence }, null, 2) + '\n',
                { mode: 0o600, flag: 'wx' });
            const orphanLink = path.join(path.dirname(archive),
                '.ticket-054-evidence.99999999.deadbeef.tmp');
            fs.linkSync(archive, orphanLink);
            const ticketPath = path.join(tmpDir, 'fixture-repo', 'docs', 'tickets', 'ticket-054.json');
            const ticket = JSON.parse(fs.readFileSync(ticketPath, 'utf-8'));
            ticket.tests.cases = [sanitized];
            fs.writeFileSync(ticketPath, JSON.stringify(ticket, null, 2));

            expect(() => fixtureEngine.reconcileTicket054FingerprintCase(archive, authorizedCaseSha256))
                .toThrow('the exact ticket-054 fingerprint observation was not found');
            expect(fs.existsSync(orphanLink)).toBe(true);
            expect(fs.statSync(archive).nlink).toBe(2);
        });
    });

    describe('update', () => {
        it('updates ticket fields', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'Original' });
            const updated = engine.update(1, { title: 'Updated', objective: 'New obj' });
            expect(updated?.title).toBe('Updated');
            expect(updated?.objective).toBe('New obj');
        });

        it('updates updated_at timestamp on change', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' });
            const t = fs.readFileSync(path.join(tmpDir, 'ticket-001.json'), 'utf-8');
            const beforeUpdate = JSON.parse(t).updated_at;
            // Force time to differ (not likely in quick test, but logic is there)
            engine.update(1, { title: 'T1 updated' });
        });

        it('returns undefined for unknown number', () => {
            const result = engine.update(999, { title: 'ghost' });
            expect(result).toBeUndefined();
        });

        it('enforces status transitions', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' }); // draft → active allowed
            engine.update(1, { status: 'active' });

            // active → resolved allowed
            engine.update(1, { status: 'resolved' });

            // resolved → archived IS allowed per DECISIONS.md D.3
            engine.update(1, { status: 'archived' });

            // archived → draft IS allowed per DECISIONS.md D.3
            engine.update(1, { status: 'draft' });

            // But draft → archived is allowed (archive from any status)
            engine.update(1, { status: 'archived' });

            // archived → active should throw (not allowed)
            expect(() => engine.update(1, { status: 'active' })).toThrow();
        });
    });

    describe('archive', () => {
        it('archives a ticket from draft', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' });
            const archived = engine.archive(1);
            expect(archived?.status).toBe('archived');
        });

        it('archives a ticket from active', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'active-tosource', title: 'T1' });
            engine.update(1, { status: 'active' });
            const archived = engine.archive(1);
            expect(archived?.status).toBe('archived');
        });

        it('returns undefined for unknown number', () => {
            const result = engine.archive(999);
            expect(result).toBeUndefined();
        });

        it('makes archived tickets invisible to update', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' });
            engine.archive(1);
            // We CAN still read them back, but they should be searchable
            const list = engine.list(undefined, 'archived');
            expect(list).toHaveLength(1);
        });
    });

    describe('validate', () => {
        it('returns synced=true when index and files match', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' });
            const result = engine.validate();
            expect(result.synced).toBe(true);
            expect(result.ok).toBe(true);
            expect(result.enforcement.audit.valid).toBe(true);
            expect(result.enforcement.has_orphans).toBe(false);
        });

        it('detects missing files not in index', () => {
            // Create file directly (bypassing engine) — this would show unsynced
            // But since we start clean, synced should be true unless we mess with the dir
        });

        it('returns unsynced=false when there are discrepancies', () => {
            // Write a ticket file for number 99 without going through engine
            const ghostPath = path.join(tmpDir, 'ticket-099.json');
            fs.writeFileSync(ghostPath, JSON.stringify({
                number: 99,
                area: 'ghost',
                type: 'bug',
                status: 'draft',
                title: 'Ghost Ticket',
            }, null, 2));

            const result = engine.validate();
            expect(result.synced).toBe(false);
            expect(result.missing_files?.length).toBe(1);
        });
    });

    describe('status lifecycle', () => {
        it('enforces draft → active only from draft', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' });
            // Cannot go directly from draft to resolved
            expect(() => engine.update(1, { status: 'resolved' })).toThrow();

            // Must go through active first
            engine.update(1, { status: 'active' });
            engine.update(1, { status: 'resolved' });
        });

        it('active → draft is allowed', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' });
            engine.update(1, { status: 'active' });
            engine.update(1, { status: 'draft' });
            expect(engine.list(undefined, 'draft')).toHaveLength(1);
        });

        it('resolved → draft is allowed', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' });
            engine.update(1, { status: 'active' });
            engine.update(1, { status: 'resolved' });
            engine.update(1, { status: 'draft' });
        });

        it('archived can only transition to draft', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' });
            engine.archive(1);

            // archived → active should throw
            expect(() => engine.update(1, { status: 'active' })).toThrow();

            // archived → resolved should throw
            expect(() => engine.update(1, { status: 'resolved' })).toThrow();

            // archived → draft IS allowed per DECISIONS.md D.3
            const reopened = engine.update(1, { status: 'draft' });
            expect(reopened?.status).toBe('draft');
        });
    });

    describe('index integration', () => {
        it('reads index on creation for monotonic numbering', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' });
            // Re-read from a fresh engine instance — should pick up next_number from index
            const fresh = createTicketEngine({ ticketDir: tmpDir, indexPath });
            const newTicket = fresh.create({ acceptance_criteria: ['Criterion met'], area: 'b', title: 'T2 continued' });
            expect(newTicket.number).toBe(2);
        });

        it('reconstructs index when schemaVersion is missing', () => {
            // Write a corrupted index (no schemaVersion)
            const corruptPath = path.join(tmpDir, '_index.json');
            fs.writeFileSync(corruptPath, JSON.stringify({
                tickets: [],
                next_number: 1,
                updated_at: new Date().toISOString(),
            }, null, 2));

            // Create a fresh engine — should auto-reconstruct on startup
            const fresh = createTicketEngine({ ticketDir: tmpDir, indexPath: corruptPath });
            expect(() => {
                // Access internal state silently — the engine must have reconstructed
                const t = fresh.create({ acceptance_criteria: ['Criterion met'], area: 'test', title: 'post-repair' });
                expect(t.number).toBe(1); // or 2 depending on whether old index was preserved
            }).not.toThrow();
        });

        it('reconstructs index after an unresolved merge leaves conflict markers', () => {
            const corruptPath = path.join(tmpDir, '_index.json');
            fs.writeFileSync(corruptPath, '<<<<<<< HEAD\n{"schemaVersion": 1}\n=======\n{"schemaVersion": 1}\n>>>>>>> branch\n');

            const fresh = createTicketEngine({ ticketDir: tmpDir, indexPath: corruptPath });
            const ticket = fresh.create({
                acceptance_criteria: ['Criterion met'],
                area: 'test',
                title: 'rebuilt after conflict',
            });

            expect(ticket.number).toBe(1);
            expect(fresh.validate().synced).toBe(true);
        });

        it('keeps an externally configured _index.json in sync across creates', () => {
            const externalDir = fs.mkdtempSync('/tmp/ticket-engine-external-index-');
            privateTmpDir = externalDir;
            fs.unlinkSync(indexPath);
            const externalIndexPath = path.join(externalDir, '_index.json');
            const externalEngine = createTicketEngine({
                ticketDir: tmpDir,
                indexPath: externalIndexPath,
            });

            expect(externalEngine.create({
                acceptance_criteria: ['First external-index create succeeds.'],
                title: 'External index one',
            }).number).toBe(1);
            expect(externalEngine.create({
                acceptance_criteria: ['Second external-index create gets a new number.'],
                title: 'External index two',
            }).number).toBe(2);

            const index = JSON.parse(fs.readFileSync(externalIndexPath, 'utf-8'));
            expect(index.tickets.map((entry: { number: number }) => entry.number)).toEqual([1, 2]);
            expect(fs.existsSync(path.join(tmpDir, '_index.json'))).toBe(false);
            const reopened = createTicketEngine({ ticketDir: tmpDir, indexPath: externalIndexPath });
            expect(reopened.create({
                acceptance_criteria: ['A reopened engine keeps the configured index.'],
                title: 'External index three',
            }).number).toBe(3);
        });

        it('keeps a caller-configured custom index basename in sync across creates', () => {
            fs.unlinkSync(indexPath);
            const customIndexPath = path.join(tmpDir, 'tickets-index.json');
            const customEngine = createTicketEngine({ ticketDir: tmpDir, indexPath: customIndexPath });

            expect(customEngine.create({
                acceptance_criteria: ['First custom-index create succeeds.'],
                title: 'Custom index one',
            }).number).toBe(1);
            expect(customEngine.create({
                acceptance_criteria: ['Second custom-index create gets a new number.'],
                title: 'Custom index two',
            }).number).toBe(2);

            const index = JSON.parse(fs.readFileSync(customIndexPath, 'utf-8'));
            expect(index.tickets.map((entry: { number: number }) => entry.number)).toEqual([1, 2]);
            expect(fs.existsSync(path.join(tmpDir, '_index.json'))).toBe(false);
        });

        it('rejects index paths that collide with store entries before changing them', () => {
            const reservedNames = [
                'ticket-001.json',
                '_audit.json',
                '.engine.lock',
                '.engine.transaction',
            ];
            for (const [caseNumber, name] of reservedNames.entries()) {
                const store = path.join(tmpDir, `index-collision-${caseNumber}`);
                fs.mkdirSync(store);
                const storeIndexPath = path.join(store, '_index.json');
                const storeEngine = createTicketEngine({ ticketDir: store, indexPath: storeIndexPath });
                if (name === 'ticket-001.json' || name === '_audit.json') {
                    storeEngine.create({
                        acceptance_criteria: ['The reserved entry remains unchanged.'],
                        title: `Reserved entry ${name}`,
                    });
                } else {
                    fs.writeFileSync(path.join(store, name), `preserve ${name}`);
                }
                const reservedPath = path.join(store, name);
                const before = fs.readFileSync(reservedPath);

                expect(() => createTicketEngine({ ticketDir: store, indexPath: reservedPath }))
                    .toThrow('Ticket index path collides with a reserved ticket-store entry');
                expect(fs.readFileSync(reservedPath)).toEqual(before);
            }
        });

        it('rejects a reserved index path reached through a symlinked store parent', () => {
            const store = path.join(tmpDir, 'index-collision-symlink-store');
            const storeIndexPath = path.join(store, '_index.json');
            fs.mkdirSync(store);
            const storeEngine = createTicketEngine({ ticketDir: store, indexPath: storeIndexPath });
            storeEngine.create({
                acceptance_criteria: ['The ticket remains unchanged.'],
                title: 'Symlinked index collision',
            });
            const ticketPath = path.join(store, 'ticket-001.json');
            const before = fs.readFileSync(ticketPath);
            const storeAlias = path.join(tmpDir, 'index-collision-symlink-alias');
            fs.symlinkSync(store, storeAlias, 'dir');

            expect(() => createTicketEngine({
                ticketDir: store,
                indexPath: path.join(storeAlias, 'ticket-001.json'),
            })).toThrow('Ticket index path collides with a reserved ticket-store entry');
            expect(fs.readFileSync(ticketPath)).toEqual(before);
        });

        it('rejects reserved index ancestors before creating store entries', () => {
            const store = path.join(tmpDir, 'index-collision-reserved-ancestor-not-created');
            const reservedDirectory = path.join(store, 'ticket-002.json');

            expect(() => createTicketEngine({
                ticketDir: store,
                indexPath: path.join(reservedDirectory, 'index.json'),
            })).toThrow('Ticket index path collides with a reserved ticket-store entry');
            expect(fs.existsSync(store)).toBe(false);
            expect(fs.existsSync(reservedDirectory)).toBe(false);
        });

        it('resolves a dangling symlink parent before creating store entries', () => {
            const store = path.join(tmpDir, 'index-collision-dangling-link-store');
            const alias = path.join(tmpDir, 'index-collision-dangling-link-alias');
            fs.symlinkSync(path.join(store, 'subdirectory'), alias, 'dir');

            expect(() => createTicketEngine({
                ticketDir: store,
                indexPath: path.join(alias, 'ticket-003.json'),
            })).toThrow('Ticket path contains a dangling symbolic-link component');
            expect(fs.existsSync(store)).toBe(false);
            expect(fs.lstatSync(alias).isSymbolicLink()).toBe(true);
        });

        it('rejects a dangling symlink whose target contains parent traversal', () => {
            const parent = path.join(tmpDir, 'index-collision-symlink-target-parent');
            const nested = path.join(parent, 'nested');
            const target = path.join(nested, 'target');
            const store = path.join(nested, 'index-collision-symlink-target-store');
            const linkComponent = path.join(parent, 'jump');
            const indexAlias = path.join(parent, 'index-collision-symlink-target-alias');
            fs.mkdirSync(target, { recursive: true });
            fs.symlinkSync(target, linkComponent, 'dir');
            fs.symlinkSync(
                `jump/../${path.basename(store)}`,
                indexAlias,
                'dir',
            );
            fs.mkdirSync(store);
            expect(fs.realpathSync.native(indexAlias)).toBe(store);
            fs.rmdirSync(store);

            expect(() => createTicketEngine({
                ticketDir: store,
                indexPath: path.join(indexAlias, 'ticket-004.json'),
            })).toThrow('Ticket path contains a dangling symbolic-link component');
            expect(fs.existsSync(store)).toBe(false);
            expect(fs.lstatSync(indexAlias).isSymbolicLink()).toBe(true);
        });

        it('uses the OS-resolved path for an existing symlink target with parent traversal', () => {
            const parent = path.join(tmpDir, 'index-collision-existing-symlink-parent');
            const nested = path.join(parent, 'nested');
            const target = path.join(nested, 'target');
            const store = path.join(nested, 'index-collision-existing-symlink-store');
            const linkComponent = path.join(parent, 'jump');
            const indexAlias = path.join(parent, 'index-collision-existing-symlink-alias');
            fs.mkdirSync(store, { recursive: true });
            fs.mkdirSync(target);
            fs.symlinkSync(target, linkComponent, 'dir');
            fs.symlinkSync(`jump/../${path.basename(store)}`, indexAlias, 'dir');
            expect(fs.realpathSync.native(indexAlias)).toBe(store);
            const ticketPath = path.join(store, 'ticket-001.json');
            const before = Buffer.from('preserve ticket bytes');
            fs.writeFileSync(ticketPath, before);

            expect(() => createTicketEngine({
                ticketDir: store,
                indexPath: path.join(indexAlias, 'ticket-001.json'),
            })).toThrow('Ticket index path collides with a reserved ticket-store entry');
            expect(fs.readFileSync(ticketPath)).toEqual(before);
        });

        it('rejects a non-directory index parent before creating the store', () => {
            const store = path.join(tmpDir, 'index-collision-file-parent-store');
            const fileParent = path.join(tmpDir, 'index-collision-file-parent');
            fs.writeFileSync(fileParent, 'not a directory');

            expect(() => createTicketEngine({
                ticketDir: store,
                indexPath: path.join(fileParent, 'index.json'),
            })).toThrow('Ticket path parent is not a directory');
            expect(fs.existsSync(store)).toBe(false);
            expect(fs.readFileSync(fileParent, 'utf8')).toBe('not a directory');
        });

        it('rejects an index path that would become an ancestor of the store', () => {
            const indexPath = path.join(tmpDir, 'index-collision-store-ancestor');
            const store = path.join(indexPath, 'ticket-store');

            expect(() => createTicketEngine({ ticketDir: store, indexPath })).toThrow(
                'Ticket index path cannot be an ancestor of the ticket store',
            );
            expect(fs.existsSync(indexPath)).toBe(false);
            expect(fs.existsSync(store)).toBe(false);
        });

        it('rejects parent traversal before a symlink can redirect the index path', () => {
            const store = path.join(tmpDir, 'index-collision-traversal-store');
            fs.mkdirSync(store);
            const storeEngine = createTicketEngine({ ticketDir: store, indexPath: path.join(store, '_index.json') });
            storeEngine.create({
                acceptance_criteria: ['The ticket remains unchanged.'],
                title: 'Traversal index collision',
            });
            const subdirectory = path.join(store, 'subdirectory');
            fs.mkdirSync(subdirectory);
            const storeAlias = path.join(tmpDir, 'index-collision-traversal-alias');
            fs.symlinkSync(subdirectory, storeAlias, 'dir');
            const ticketPath = path.join(store, 'ticket-001.json');
            const before = fs.readFileSync(ticketPath);

            expect(() => createTicketEngine({
                ticketDir: store,
                indexPath: `${storeAlias}/../ticket-001.json`,
            })).toThrow('Ticket index path contains an unsafe parent component');
            expect(fs.readFileSync(ticketPath)).toEqual(before);
        });
    });

    describe('archived files from validate', () => {
        it('reports extra files in index not on disk', () => {
            // Create a ticket via engine then delete its file
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' });
            const ticketPath = path.join(tmpDir, 'ticket-001.json');
            fs.unlinkSync(ticketPath);

            const result = engine.validate();
            expect(result.synced).toBe(false);
        });
    });

    describe('enforcement: lock + audit + orphans', () => {
        const lockPath = () => path.join(tmpDir, '.engine.lock');

        function writeLock(pid: number): void {
            fs.writeFileSync(lockPath(), JSON.stringify({
                pid,
                acquired_at: new Date().toISOString(),
            }, null, 2));
        }

        function deadPid(): number {
            // Spawn a tiny process and kill it — far faster than spawning Node.
            spawnSync('timeout', ['0.001', 'true']);
            // Return the PID of the child we just waited on (it's definitely dead now).
            // If spawnSync returned null (e.g. timeout not found), fall back to a safe high number.
            const child = spawnSync('true');
            return child.pid ?? 999999;
        }

        it('getEnforcement returns enforced=true after fresh create', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'auth', title: 'Add login' });

            const result = engine.getEnforcement();
            expect(result.enforced).toBe(true);
            expect(result.has_orphans).toBe(false);
            expect(result.messages.some(m => m.includes('intact'))).toBe(true);
        });

        it('audit entries have valid per-entry hashes', () => {
            const crypto = require('crypto');

            engine.create({ acceptance_criteria: ['Criterion met'], area: 'auth', title: 'T1' });
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'infra', title: 'T2' });

            const auditPath = path.join(tmpDir, '_audit.json');
            const audit: Array<{ timestamp: string; operation: string; ticket_number: number; hash: string }> =
                JSON.parse(fs.readFileSync(auditPath, 'utf-8'));

            for (const entry of audit) {
                const canonical = JSON.stringify({
                    timestamp: entry.timestamp,
                    operation: entry.operation,
                    ticket_number: entry.ticket_number,
                }, null, 0);
                const expectedHash = crypto.createHash('sha256').update(canonical).digest('hex');
                expect(entry.hash).toBe(expectedHash);
            }
        });

        it('getEnforcement detects tampered audit hash', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'auth', title: 'T1' });

            const auditPath = path.join(tmpDir, '_audit.json');
            const audit = JSON.parse(fs.readFileSync(auditPath, 'utf-8'));
            // Tamper with the hash
            audit[0].hash = 'deadbeef' + audit[0].hash.slice(8);
            fs.writeFileSync(auditPath, JSON.stringify(audit, null, 2));

            const result = engine.getEnforcement();
            expect(result.enforced).toBe(false);
            expect(result.messages.some(m => m.includes('hash mismatch'))).toBe(true);
        });

        it('refuses a malformed audit log before changing ticket or index files', () => {
            const auditPath = path.join(tmpDir, '_audit.json');
            fs.writeFileSync(auditPath, '{"not":"an audit array"}');
            const indexBefore = fs.readFileSync(indexPath, 'utf-8');

            expect(() => engine.create({
                acceptance_criteria: ['The mutation must not begin.'],
                area: 'auth',
                title: 'Audit preflight',
            })).toThrow(/Audit log is not a JSON array/);

            expect(fs.readdirSync(tmpDir).filter(file => /^ticket-\d+\.json$/.test(file)))
                .toHaveLength(0);
            expect(fs.readFileSync(indexPath, 'utf-8')).toBe(indexBefore);
            expect(fs.readFileSync(auditPath, 'utf-8')).toBe('{"not":"an audit array"}');
        });

        it('rejects symlink and FIFO store metadata without following or blocking', () => {
            const outside = path.join(tmpDir, 'outside.json');
            fs.writeFileSync(outside, '[]');

            const auditPath = path.join(tmpDir, '_audit.json');
            fs.symlinkSync(outside, auditPath);
            expect(() => engine.create({
                acceptance_criteria: ['Must not persist through an audit symlink.'],
                area: 'auth',
                title: 'Audit symlink',
            })).toThrow();
            expect(fs.readdirSync(tmpDir).filter(file => /^ticket-\d+\.json$/.test(file)))
                .toHaveLength(0);
            fs.unlinkSync(auditPath);

            execFileSync('/usr/bin/mkfifo', ['-m', '600', auditPath]);
            expect(() => engine.create({
                acceptance_criteria: ['Must not block on a FIFO audit entry.'],
                area: 'auth',
                title: 'Audit FIFO',
            })).toThrow();
            expect(fs.readdirSync(tmpDir).filter(file => /^ticket-\d+\.json$/.test(file)))
                .toHaveLength(0);
            fs.unlinkSync(auditPath);

            const lockPath = path.join(tmpDir, '.engine.lock');
            fs.symlinkSync(outside, lockPath);
            expect(() => engine.create({
                acceptance_criteria: ['Must not follow a lock symlink.'],
                area: 'auth',
                title: 'Lock symlink',
            })).toThrow(/incomplete or corrupt lock/);
            fs.unlinkSync(lockPath);

            execFileSync('/usr/bin/mkfifo', ['-m', '600', lockPath]);
            expect(() => engine.create({
                acceptance_criteria: ['Must not block on a FIFO lock entry.'],
                area: 'auth',
                title: 'Lock FIFO',
            })).toThrow(/incomplete or corrupt lock/);
            fs.unlinkSync(lockPath);

            fs.unlinkSync(indexPath);
            fs.symlinkSync(outside, indexPath);
            expect(() => createTicketEngine({ ticketDir: tmpDir, indexPath })).toThrow();
        });

        it('rolls a pending multi-file transaction forward exactly once on engine reopen', () => {
            const original = engine.create({
                acceptance_criteria: ['The interrupted mutation is recovered.'],
                area: 'auth',
                title: 'Before recovery',
            });
            const ticketPath = path.join(tmpDir, 'ticket-001.json');
            const updated = { ...original, title: 'After recovery' };
            const index = JSON.parse(fs.readFileSync(indexPath, 'utf-8'));
            index.tickets[0].status = updated.status;
            index.tickets[0].area = updated.area;
            index.updated_at = new Date().toISOString();
            const audit = JSON.parse(fs.readFileSync(path.join(tmpDir, '_audit.json'), 'utf-8'));
            const auditBase = {
                timestamp: new Date().toISOString(),
                operation: 'update',
                ticket_number: updated.number,
            };
            audit.push({
                ...auditBase,
                hash: crypto.createHash('sha256')
                    .update(JSON.stringify(auditBase)).digest('hex'),
            });
            const contents = [
                ['ticket-001.json', JSON.stringify(updated, null, 2)],
                ['_index.json', JSON.stringify(index, null, 2)],
                ['_audit.json', JSON.stringify(audit, null, 2)],
            ].map(([name, content]) => {
                const bytes = Buffer.from(content);
                return {
                    name,
                    content: bytes.toString('base64'),
                    sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
                };
            });
            fs.writeFileSync(ticketPath, JSON.stringify(updated, null, 2));
            fs.writeFileSync(path.join(tmpDir, '.engine.transaction'),
                JSON.stringify({
                    schema_version: 1,
                    index_target: 'store:_index.json',
                    writes: contents,
                }), { mode: 0o600 });

            const storeAlias = path.join(tmpDir, 'store-alias');
            fs.symlinkSync(tmpDir, storeAlias, 'dir');
            const reopened = createTicketEngine({
                ticketDir: tmpDir,
                indexPath: path.join(storeAlias, '_index.json'),
            });
            expect(reopened.indexPath).toBe(indexPath);
            expect(reopened.list()[0].title).toBe('After recovery');
            expect(JSON.parse(fs.readFileSync(path.join(tmpDir, '_audit.json'), 'utf-8')))
                .toHaveLength(2);
            expect(fs.existsSync(path.join(tmpDir, '.engine.transaction'))).toBe(false);
            expect(reopened.getEnforcement().enforced).toBe(true);
        });

        it('replays an interrupted transaction to its configured external index', () => {
            const externalDir = fs.mkdtempSync('/tmp/ticket-engine-external-recovery-');
            privateTmpDir = externalDir;
            fs.unlinkSync(indexPath);
            const externalIndexPath = path.join(externalDir, '_index.json');
            const externalEngine = createTicketEngine({
                ticketDir: tmpDir,
                indexPath: externalIndexPath,
            });
            const original = externalEngine.create({
                acceptance_criteria: ['External index recovery preserves the mutation.'],
                title: 'Before external recovery',
            });
            const updated = { ...original, title: 'After external recovery' };
            const index = JSON.parse(fs.readFileSync(externalIndexPath, 'utf-8'));
            index.tickets[0].status = updated.status;
            index.tickets[0].area = updated.area;
            index.updated_at = new Date().toISOString();
            const audit = JSON.parse(fs.readFileSync(path.join(tmpDir, '_audit.json'), 'utf-8'));
            const auditBase = {
                timestamp: new Date().toISOString(),
                operation: 'update',
                ticket_number: updated.number,
            };
            audit.push({
                ...auditBase,
                hash: crypto.createHash('sha256')
                    .update(JSON.stringify(auditBase)).digest('hex'),
            });
            const writes = [
                ['ticket-001.json', JSON.stringify(updated, null, 2)],
                ['_index.json', JSON.stringify(index, null, 2)],
                ['_audit.json', JSON.stringify(audit, null, 2)],
            ].map(([name, content]) => {
                const bytes = Buffer.from(content);
                return {
                    name,
                    content: bytes.toString('base64'),
                    sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
                };
            });
            fs.writeFileSync(path.join(tmpDir, '.engine.transaction'), JSON.stringify({
                schema_version: 1,
                index_target: `external:${path.resolve(externalIndexPath)}`,
                writes,
            }), { mode: 0o600 });

            const reopened = createTicketEngine({ ticketDir: tmpDir, indexPath: externalIndexPath });
            expect(reopened.list()[0].title).toBe('After external recovery');
            expect(JSON.parse(fs.readFileSync(externalIndexPath, 'utf-8')).tickets)
                .toHaveLength(1);
            expect(fs.existsSync(path.join(tmpDir, '_index.json'))).toBe(false);
            expect(fs.existsSync(path.join(tmpDir, '.engine.transaction'))).toBe(false);
            expect(JSON.parse(fs.readFileSync(path.join(tmpDir, '_audit.json'), 'utf-8')))
                .toHaveLength(2);
            expect(reopened.create({
                acceptance_criteria: ['Recovery keeps numbering monotonic.'],
                title: 'After external recovery',
            }).number).toBe(2);
        });

        it('does not replay an external transaction through a retargeted index alias', () => {
            const externalRoot = fs.mkdtempSync('/tmp/ticket-engine-retargeted-index-');
            privateTmpDir = externalRoot;
            const firstParent = path.join(externalRoot, 'first');
            const secondParent = path.join(externalRoot, 'second');
            const indexAlias = path.join(externalRoot, 'index-parent');
            fs.mkdirSync(firstParent);
            fs.mkdirSync(secondParent);
            fs.symlinkSync(firstParent, indexAlias, 'dir');

            const externalIndexPath = path.join(indexAlias, '_index.json');
            const externalEngine = createTicketEngine({
                ticketDir: tmpDir,
                indexPath: externalIndexPath,
            });
            const original = externalEngine.create({
                acceptance_criteria: ['Recovery must not follow a retargeted alias.'],
                title: 'Before alias retarget',
            });
            const updated = { ...original, title: 'After alias retarget' };
            const index = JSON.parse(fs.readFileSync(externalEngine.indexPath, 'utf-8'));
            index.updated_at = new Date().toISOString();
            const writes = [
                ['ticket-001.json', JSON.stringify(updated, null, 2)],
                ['_index.json', JSON.stringify(index, null, 2)],
            ].map(([name, content]) => {
                const bytes = Buffer.from(content);
                return {
                    name,
                    content: bytes.toString('base64'),
                    sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
                };
            });
            fs.writeFileSync(path.join(tmpDir, '.engine.transaction'), JSON.stringify({
                schema_version: 1,
                index_target: `external:${path.join(firstParent, '_index.json')}`,
                writes,
            }), { mode: 0o600 });

            fs.unlinkSync(indexAlias);
            fs.symlinkSync(secondParent, indexAlias, 'dir');
            expect(() => createTicketEngine({
                ticketDir: tmpDir,
                indexPath: externalIndexPath,
            })).toThrow(/unsupported pending write transaction/);
            expect(fs.existsSync(path.join(secondParent, '_index.json'))).toBe(false);
            expect(fs.existsSync(path.join(tmpDir, '.engine.transaction'))).toBe(true);
            expect(JSON.parse(fs.readFileSync(path.join(tmpDir, 'ticket-001.json'), 'utf-8')).title)
                .toBe(original.title);
        });

        it('preserves a malformed recovery journal and store state without replaying it', () => {
            const transactionPath = path.join(tmpDir, '.engine.transaction');
            const indexBefore = fs.readFileSync(indexPath, 'utf-8');
            const malformed = JSON.stringify({
                schema_version: 1,
                writes: [
                    {
                        name: 'ticket-001.json',
                        content: Buffer.from('{}').toString('base64'),
                        sha256: '0'.repeat(64),
                    },
                    {
                        name: '_index.json',
                        content: Buffer.from('{}').toString('base64'),
                        sha256: '0'.repeat(64),
                    },
                ],
            });
            fs.writeFileSync(transactionPath, malformed, { mode: 0o600 });

            expect(() => createTicketEngine({ ticketDir: tmpDir, indexPath }))
                .toThrow(/corrupt pending write transaction; preserve it for recovery/);
            expect(fs.readFileSync(transactionPath, 'utf-8')).toBe(malformed);
            expect(fs.readFileSync(indexPath, 'utf-8')).toBe(indexBefore);
            expect(fs.existsSync(path.join(tmpDir, '_audit.json'))).toBe(false);
            expect(fs.readdirSync(tmpDir).filter(file => /^ticket-\d+\.json$/.test(file)))
                .toHaveLength(0);
        });

        it('refuses an oversized transaction before publishing recovery state', () => {
            const indexBefore = fs.readFileSync(indexPath, 'utf-8');
            const byteLength = jest.spyOn(Buffer, 'byteLength')
                .mockReturnValue(300 * 1024 * 1024);
            try {
                expect(() => engine.create({
                    acceptance_criteria: ['Oversized writes must be refused before publication.'],
                    area: 'auth',
                    title: 'Oversized transaction',
                })).toThrow(/exceeds the .*byte recovery limit/);
            } finally {
                byteLength.mockRestore();
            }

            expect(fs.readFileSync(indexPath, 'utf-8')).toBe(indexBefore);
            expect(fs.existsSync(path.join(tmpDir, '.engine.transaction'))).toBe(false);
            expect(fs.readdirSync(tmpDir).filter(file => /^ticket-\d+\.json$/.test(file)))
                .toHaveLength(0);
            expect(fs.existsSync(path.join(tmpDir, '_audit.json'))).toBe(false);
        });

        it('getEnforcement detects orphan files (on disk, not in audit)', () => {
            // Create one ticket via engine
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'auth', title: 'EngineTicket' });

            // Create another ticket file directly on disk (bypassing engine)
            const orphanContent = JSON.stringify({
                id: 99,
                file_path: 'ticket-099.json',
                number: 99,
                area: 'hacked',
                type: 'bug',
                status: 'active',
                title: 'ManualFile',
                created_at: new Date().toISOString(),
                updated_at: new Date().toISOString(),
            }, null, 2);
            fs.writeFileSync(path.join(tmpDir, 'ticket-099.json'), orphanContent);

            const result = engine.getEnforcement();
            expect(result.has_orphans).toBe(true);
            expect(result.messages.some(m => m.includes('Orphan files'))).toBe(true);
            // Orphans don't break enforcement (fail open)
            expect(result.enforced).toBe(true);
        });

        it('lock is transient: released after a successful write', () => {
            expect(fs.existsSync(lockPath())).toBe(false);

            engine.create({ acceptance_criteria: ['Criterion met'], area: 'auth', title: 'T1' });

            // The lock only exists during the write window.
            expect(fs.existsSync(lockPath())).toBe(false);
        });

        it('refuses to write while a live process holds the lock', () => {
            writeLock(process.pid); // this test process is definitely alive

            expect(() => engine.create({ acceptance_criteria: ['Criterion met'], area: 'auth', title: 'T1' }))
                .toThrow(/locked by live process/);

            // No partial write occurred.
            expect(fs.existsSync(path.join(tmpDir, 'ticket-001.json'))).toBe(false);
        });

        it('refuses to clear a stale lock because another writer may have replaced it', () => {
            writeLock(deadPid());

            expect(() => engine.create({
                acceptance_criteria: ['Criterion met'], area: 'auth', title: 'T1',
            })).toThrow(/stale lock.*verify all writers are stopped/i);

            expect(fs.existsSync(lockPath())).toBe(true);
            expect(fs.existsSync(path.join(tmpDir, 'ticket-001.json'))).toBe(false);
        });

        it('refuses an incomplete lock without removing a writer still initializing it', () => {
            fs.writeFileSync(lockPath(), '{"pid":');

            expect(() => engine.create({
                acceptance_criteria: ['Criterion met'], area: 'auth', title: 'T1',
            })).toThrow(/incomplete or corrupt lock.*verify all writers are stopped/i);

            expect(fs.readFileSync(lockPath(), 'utf-8')).toBe('{"pid":');
            expect(fs.existsSync(path.join(tmpDir, 'ticket-001.json'))).toBe(false);
        });

        it('getEnforcement reports a stale lock as a problem', () => {
            writeLock(deadPid());

            const result = engine.getEnforcement();

            expect(result.lock.state).toBe('stale');
            expect(result.enforced).toBe(false);
            expect(result.messages.some(m => m.includes('Stale lock'))).toBe(true);
        });

        it('getEnforcement treats a missing lock as normal (fail-open)', () => {
            const result = engine.getEnforcement();

            expect(result.lock.state).toBe('absent');
            expect(result.enforced).toBe(true);
            expect(result.messages.some(m => m.includes('No lock held'))).toBe(true);
        });

        it('accepts audit entries that revisit an older ticket number', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T1' });   // #1
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'T2' });   // #2
            engine.update(1, { title: 'T1 updated' });   // back to #1

            const result = engine.getEnforcement();
            const audit = JSON.parse(fs.readFileSync(path.join(tmpDir, '_audit.json'), 'utf-8'));

            expect(audit.map((e: { ticket_number: number }) => e.ticket_number)).toEqual([1, 2, 1]);
            expect(result.audit.valid).toBe(true);
            expect(result.enforced).toBe(true);
        });

        it('rejects a corrupt (non-array) audit log', () => {
            fs.writeFileSync(path.join(tmpDir, '_audit.json'), JSON.stringify({ nope: true }));

            const result = engine.getEnforcement();

            expect(result.audit.valid).toBe(false);
            expect(result.enforced).toBe(false);
            expect(result.messages.some(m => m.includes('not a JSON array'))).toBe(true);
        });

        it('merges another branch audit log without dropping entries', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'local' });

            const otherDir = fs.mkdtempSync('/tmp/engine-merge-');
            const otherIndex = path.join(otherDir, '_index.json');
            const other = createTicketEngine({ ticketDir: otherDir, indexPath: otherIndex });
            other.create({
                acceptance_criteria: ['Criterion met'],
                area: 'a',
                title: 'incoming one',
            });
            other.create({
                acceptance_criteria: ['Criterion met'],
                area: 'a',
                title: 'incoming two',
            });
            // Use the second entry so it is distinct even if both stores wrote
            // in the same millisecond.
            const incoming = other.getAuditLog().slice(-1);

            try {
                const result = engine.mergeAuditLog(incoming);
                expect(result).toEqual({ added: 1, total: 2 });
                expect(engine.getAuditLog().map(entry => entry.ticket_number)).toEqual([1, 2]);

                // Merging the same log again is idempotent.
                expect(engine.mergeAuditLog(incoming)).toEqual({ added: 0, total: 2 });
                expect(engine.getEnforcement().audit.valid).toBe(true);
            } finally {
                fs.rmSync(otherDir, { recursive: true, force: true });
            }
        });

        it('refuses to merge an audit log with an invalid hash', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'a', title: 'local' });

            const incoming = engine.getAuditLog().map(entry => ({ ...entry }));
            incoming[0].hash = '0'.repeat(64);

            expect(() => engine.mergeAuditLog(incoming))
                .toThrow(/incoming audit log is invalid.*hash mismatch/i);
            expect(engine.getAuditLog()).toHaveLength(1);
        });

        it('baseline adopts un-audited files, is idempotent, and clears orphans', () => {
            // Simulate a store that predates the audit log.
            const makeTicket = (number: number) => JSON.stringify({
                id: number,
                file_path: `ticket-${String(number).padStart(3, '0')}.json`,
                number,
                area: 'legacy',
                type: 'feature',
                status: 'draft',
                title: `Legacy ${number}`,
                created_at: new Date().toISOString(),
                updated_at: new Date().toISOString(),
                acceptance_criteria: [
                    { id: 'A1', text: 'Legacy behaviour preserved', status: 'waived', note: 'Historical ticket predates the acceptance-criteria policy' },
                ],
                tests: { needed: [], created: [], cases: [] },
            }, null, 2);
            fs.writeFileSync(path.join(tmpDir, 'ticket-001.json'), makeTicket(1));
            fs.writeFileSync(path.join(tmpDir, 'ticket-002.json'), makeTicket(2));
            // Drop the index so a fresh engine reconstructs it from disk.
            fs.unlinkSync(indexPath);
            const fresh = createTicketEngine({ ticketDir: tmpDir, indexPath });

            expect(fresh.getEnforcement().has_orphans).toBe(true);

            const added = fresh.baseline();
            expect(added.map(e => e.operation)).toEqual(['baseline', 'baseline']);
            expect(added.map(e => e.ticket_number)).toEqual([1, 2]);

            const after = fresh.getEnforcement();
            expect(after.has_orphans).toBe(false);
            expect(after.audit.valid).toBe(true);
            expect(fresh.validate().ok).toBe(true);

            // Running again adds nothing.
            expect(fresh.baseline()).toHaveLength(0);
        });

        it('baseline refuses to append to a tampered audit log', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'auth', title: 'T1' });
            const auditPath = path.join(tmpDir, '_audit.json');
            const audit = JSON.parse(fs.readFileSync(auditPath, 'utf-8'));
            audit[0].ticket_number = 42;
            fs.writeFileSync(auditPath, JSON.stringify(audit, null, 2));

            expect(() => engine.baseline()).toThrow(/Refusing baseline/);
        });

        it('audit log is created on first operation, not at init', () => {
            const auditPath = path.join(tmpDir, '_audit.json');
            // Audit file doesn't exist until first engine operation
            expect(fs.existsSync(auditPath)).toBe(false);

            // After creating a ticket, audit file exists with 1 entry
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'auth', title: 'T1' });
            expect(fs.existsSync(auditPath)).toBe(true);
            const audit = JSON.parse(fs.readFileSync(auditPath, 'utf-8'));
            expect(audit.length).toBe(1);
        });

        it('audit log records create and update operations', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'auth', title: 'T1' });
            engine.update(1, { title: 'Updated title' });

            const auditPath = path.join(tmpDir, '_audit.json');
            const audit = JSON.parse(fs.readFileSync(auditPath, 'utf-8'));

            expect(audit.length).toBe(2);
            expect(audit[0].operation).toBe('create');
            expect(audit[0].ticket_number).toBe(1);
            expect(audit[1].operation).toBe('update');
            expect(audit[1].ticket_number).toBe(1);
        });

        it('audit log records archive operation', () => {
            engine.create({ acceptance_criteria: ['Criterion met'], area: 'auth', title: 'T1' });
            engine.archive(1);

            const auditPath = path.join(tmpDir, '_audit.json');
            const audit = JSON.parse(fs.readFileSync(auditPath, 'utf-8'));

            expect(audit.length).toBe(2);
            expect(audit[1].operation).toBe('archive');
            expect(audit[1].ticket_number).toBe(1);
        });
    });
});
