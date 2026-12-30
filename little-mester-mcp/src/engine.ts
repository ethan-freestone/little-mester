import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
    atomicWriteFile,
    isRegularFile,
    readIndex,
    readRegularFile,
    readRegularFileIfExists,
    writeIndex,
    reconstructIndex,
} from './index';

const VALID_TYPES = new Set(['spike', 'feature', 'bug', 'improvement', 'doc', 'infra']);
const STATUS_TRANSITIONS: Record<string, string[]> = {
    draft: ['active', 'archived'],
    active: ['resolved', 'draft'],
    resolved: ['draft', 'archived'],
    archived: ['draft'],
};

// ── Structural enforcement: lock + audit trail ───────────────────
//
// INTENT: Every create/update/archive MUST go through the engine.
//
// This is DETECTION, not prevention. A human or agent with file write
// access can bypass it. The goal is to make a bypass obvious during
// `validate` before index/audit drift spreads.
//
// How it works:
//   1. Lock file (.engine.lock) — exists ONLY while a write is running.
//      It records the owning PID. Any existing lock blocks another writer.
//      Stale or incomplete locks require explicit cleanup after all writers
//      are stopped; an automatic unlink could remove a newly acquired lock.
//   2. Audit log (_audit.json) — append-only JSON array, one lean entry
//      per engine write. Each entry has a SHA-256 hash of its own
//      timestamp+operation+ticket_number. If those fields are edited by
//      hand, the hash no longer matches. We verify on every validate().
//   3. Orphan detection — ticket files on disk with no audit entry.
//      These are flagged for human review; never auto-deleted or
//      auto-adopted (fail-open). `audit --baseline` is the one explicit
//      adoption path.
//
// Why not a hash chain? A chain (each entry hashes the previous) is
// unnecessary overhead for a single-user local tool. One hash per entry
// is enough to detect manual edits. Lock + orphan detection + per-entry
// hashes together make engine bypasses visible.
//
// Why not signatures? We don't need to stop a motivated insider who
// already has file write access. We need accidental or convenient edits
// to be *discoverable*.
//
// INTENT (continued): Keep it lean. Each audit entry is 3 fields + 1 hash.
// No param snapshots, no merkle trees, no genesis blocks. The exact
// invariants are documented in docs/tickets/architecture/DECISIONS.md §I.

import * as crypto from 'crypto';

const LOCK_FILENAME = '.engine.lock';
const AUDIT_FILENAME = '_audit.json';
const TRANSACTION_FILENAME = '.engine.transaction';
const MAX_TRANSACTION_BYTES = 256 * 1024 * 1024;

export type AuditOperation = 'create' | 'update' | 'archive' | 'baseline' | 'privacy-redaction';

const AUDIT_OPERATIONS = new Set<AuditOperation>([
    'create', 'update', 'archive', 'baseline', 'privacy-redaction',
]);

/** A lean audit entry — one line per engine write, with per-entry hash. */
export interface AuditEntry {
    /** ISO-8601 timestamp */
    timestamp: string;
    /** Operation performed ('baseline' = one-time adoption of a pre-existing file) */
    operation: AuditOperation;
    /** Ticket number affected */
    ticket_number: number;
    /** SHA-256 of canonical JSON of timestamp+operation+ticket_number.
     *  Verifies the entry wasn't manually edited after creation. */
    hash: string;
}

export type LockState = 'absent' | 'held' | 'stale';

export interface LockStatus {
    state: LockState;
    pid?: number;
    acquired_at?: string;
    message: string;
}

export interface AuditStatus {
    valid: boolean;
    entries: number;
    messages: string[];
}

export interface EnforcementResult {
    /** true = audit hashes are valid and the lock is not stale.
     *  Orphans do NOT make this false: enforcement is fail-open. */
    enforced: boolean;
    /** true = ticket files on disk with no audit entry — flagged for human review */
    has_orphans: boolean;
    /** Absolute paths of orphan files */
    orphan_files: string[];
    lock: LockStatus;
    audit: AuditStatus;
    messages: string[];
}

export interface QualityIssue {
    ticket_number: number;
    field: 'acceptance_criteria' | 'tests';
    severity: 'error' | 'warning';
    message: string;
}

export interface QualityResult {
    /** true when there are no policy errors. Warnings do not fail the gate. */
    ok: boolean;
    tickets_checked: number;
    issues: QualityIssue[];
}

export interface ValidateResult {
    synced: boolean;
    missing_files?: string[];
    extra_files?: string[];
    enforcement: EnforcementResult;
    quality: QualityResult;
    /** true only when index is synced, enforcement is valid, no orphans exist,
     *  and every ticket passes the acceptance-criteria/test policy.
     *  The CLI exits 1 when this is false. */
    ok: boolean;
}

// ── Lock management ───────────────────────────────────────────────
// The lock is TRANSIENT: acquired immediately before a write, released
// in a finally block. If the process dies mid-write, later writers fail
// closed until an operator confirms that no writer remains and clears it.

/** True if a process with this PID exists (EPERM also means it exists). */
function isPidAlive(pid: number): boolean {
    try {
        process.kill(pid, 0);
        return true;
    } catch (err) {
        return (err as NodeJS.ErrnoException).code === 'EPERM';
    }
}

function readLockFile(lockPath: string): { pid?: number; acquired_at?: string } | null {
    try {
        return JSON.parse(readRegularFile(lockPath));
    } catch {
        return null;
    }
}

function acquireLock(ticketDir: string): void {
    const lockPath = path.join(ticketDir, LOCK_FILENAME);
    const payload = JSON.stringify({
        pid: process.pid,
        acquired_at: new Date().toISOString(),
    }, null, 2);

    try {
        fs.writeFileSync(lockPath, payload, { encoding: 'utf-8', flag: 'wx' });
        return;
    } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;

        const existing = readLockFile(lockPath);
        if (existing && typeof existing.pid === 'number' && isPidAlive(existing.pid)) {
            throw new Error(
                `Ticket directory is locked by live process PID ${existing.pid}` +
                (existing.acquired_at ? ` (acquired ${existing.acquired_at})` : '')
            );
        }
        if (existing && typeof existing.pid === 'number') {
            throw new Error(
                `Ticket directory contains a stale lock from PID ${existing.pid}; ` +
                'verify all writers are stopped and remove .engine.lock before retrying'
            );
        }
        // A lock may be visible between exclusive creation and its JSON write.
        // Treat incomplete/corrupt metadata as contention, never as permission
        // to unlink a file another writer may still be initializing.
        throw new Error(
            'Ticket directory contains an incomplete or corrupt lock; ' +
            'verify all writers are stopped and remove .engine.lock before retrying'
        );
    }
}

function releaseLock(ticketDir: string): void {
    const lockPath = path.join(ticketDir, LOCK_FILENAME);
    const existing = readLockFile(lockPath);
    // Never remove a lock owned by another live writer.
    if (!existing || existing.pid !== process.pid) return;
    try {
        fs.unlinkSync(lockPath);
    } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
    }
}

/** Run `fn` inside the write lock, always releasing it afterwards. */
function withLock<T>(ticketDir: string, indexPath: string, fn: () => T): T {
    acquireLock(ticketDir);
    try {
        const pending = decodeTransaction(ticketDir, indexPath);
        if (pending) applyTransaction(ticketDir, indexPath, pending);
        return fn();
    } finally {
        releaseLock(ticketDir);
    }
}

function inspectLock(ticketDir: string): LockStatus {
    const lockPath = path.join(ticketDir, LOCK_FILENAME);
    if (!isRegularFile(lockPath)) {
        return {
            state: 'absent',
            message: 'No lock held (normal — the lock only exists during writes)',
        };
    }

    const data = readLockFile(lockPath);
    if (!data || typeof data.pid !== 'number') {
        return {
            state: 'stale',
            message: 'Stale/corrupt lock file (no valid PID) — cleanup requires stopped writers',
        };
    }

    if (isPidAlive(data.pid)) {
        return {
            state: 'held',
            pid: data.pid,
            acquired_at: data.acquired_at,
            message: `Write in progress by live PID ${data.pid}` +
                (data.acquired_at ? ` (since ${data.acquired_at})` : ''),
        };
    }

    return {
        state: 'stale',
        pid: data.pid,
        acquired_at: data.acquired_at,
        message: `Stale lock from dead PID ${data.pid}` +
            (data.acquired_at ? ` (acquired ${data.acquired_at})` : '') +
            ' — cleanup requires stopped writers',
    };
}

// ── Audit log management ──────────────────────────────────────────

/** Read the audit log. Missing file = empty log; corrupt file throws. */
function readAuditLog(ticketDir: string): AuditEntry[] {
    const auditPath = path.join(ticketDir, AUDIT_FILENAME);
    const contents = readRegularFileIfExists(auditPath);
    if (contents === undefined) return [];
    const parsed = JSON.parse(contents);
    if (!Array.isArray(parsed)) {
        throw new Error('Audit log is not a JSON array');
    }
    return parsed as AuditEntry[];
}

/** Read the audit log, treating any problem as an empty log (for orphan detection). */
function tryReadAuditLog(ticketDir: string): AuditEntry[] {
    try {
        return readAuditLog(ticketDir);
    } catch {
        return [];
    }
}

function writeAuditLog(ticketDir: string, entries: AuditEntry[]): void {
    const auditPath = path.join(ticketDir, AUDIT_FILENAME);
    atomicWriteFile(auditPath, JSON.stringify(entries, null, 2), 0o666);
}

interface TransactionWrite {
    name: string;
    content: string;
    sha256: string;
}

interface EngineTransaction {
    schema_version: 1;
    index_target?: string;
    writes: TransactionWrite[];
}

function transactionIndexTarget(ticketDir: string, indexPath: string): string {
    const absoluteTicketDir = path.resolve(ticketDir);
    const absoluteIndexPath = path.resolve(indexPath);
    const relative = path.relative(absoluteTicketDir, absoluteIndexPath);
    if (relative !== '' && relative !== '..'
            && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative)) {
        return `store:${relative}`;
    }
    return `external:${absoluteIndexPath}`;
}

function assertPathHasNoParentTraversal(value: string, label: string): void {
    if (value.split(path.sep).includes('..')) {
        throw new Error(`${label} contains an unsafe parent component`);
    }
}

function resolvePathWithMissingSuffix(targetPath: string): string {
    let current = path.resolve(targetPath);
    const missing: string[] = [];
    while (true) {
        try {
            const realCurrent = fs.realpathSync.native(current);
            if (!fs.statSync(realCurrent).isDirectory()) {
                throw new Error('Ticket path parent is not a directory');
            }
            return path.resolve(realCurrent, ...missing);
        } catch (error) {
            const code = (error as NodeJS.ErrnoException).code;
            if (code !== 'ENOENT' && code !== 'ENOTDIR') throw error;
            try {
                const info = fs.lstatSync(current);
                if (info.isSymbolicLink()) {
                    throw new Error('Ticket path contains a dangling symbolic-link component');
                }
                if (!info.isDirectory()) {
                    throw new Error('Ticket path parent is not a directory');
                }
            } catch (statError) {
                const statCode = (statError as NodeJS.ErrnoException).code;
                if (statCode !== 'ENOENT' && statCode !== 'ENOTDIR') throw statError;
            }
            const parent = path.dirname(current);
            if (parent === current) throw error;
            missing.unshift(path.basename(current));
            current = parent;
        }
    }
}

function isDescriptorAnchoredPath(targetPath: string): boolean {
    const prefix = '/proc/self/fd/';
    return targetPath.startsWith(prefix)
        && /^\d+(?:\/|$)/.test(targetPath.slice(prefix.length));
}

function assertIndexPathDoesNotCollide(ticketDir: string, indexPath: string): void {
    const reservedStoreEntry = (name: string): boolean =>
        name === LOCK_FILENAME
        || name === AUDIT_FILENAME
        || name === TRANSACTION_FILENAME
        || /^ticket-\d+\.json$/.test(name);
    const realStorePath = resolvePathWithMissingSuffix(ticketDir);
    const realIndexParent = resolvePathWithMissingSuffix(path.dirname(indexPath));
    const realIndexPath = path.resolve(realIndexParent, path.basename(indexPath));
    if (realIndexPath === realStorePath) {
        throw new Error('Ticket index path must be a file, not the ticket-store directory');
    }
    const storeRelativeToIndex = path.relative(realIndexPath, realStorePath);
    const indexIsStoreAncestor = storeRelativeToIndex === ''
        || (storeRelativeToIndex !== '..'
            && !storeRelativeToIndex.startsWith(`..${path.sep}`)
            && !path.isAbsolute(storeRelativeToIndex));
    if (indexIsStoreAncestor) {
        throw new Error('Ticket index path cannot be an ancestor of the ticket store');
    }
    const parentRelativeToStore = path.relative(realStorePath, realIndexParent);
    const parentIsInsideStore = parentRelativeToStore === ''
        || (parentRelativeToStore !== '..'
            && !parentRelativeToStore.startsWith(`..${path.sep}`)
            && !path.isAbsolute(parentRelativeToStore));
    if (!parentIsInsideStore) return;

    const storePathComponents = parentRelativeToStore
        ? parentRelativeToStore.split(path.sep)
        : [];
    storePathComponents.push(path.basename(indexPath));
    if (storePathComponents.some(reservedStoreEntry)) {
        throw new Error('Ticket index path collides with a reserved ticket-store entry');
    }
}

function syncDirectory(ticketDir: string): void {
    const directoryFd = fs.openSync(ticketDir, 'r');
    try { fs.fsyncSync(directoryFd); } finally { fs.closeSync(directoryFd); }
}

function transactionFilePath(ticketDir: string): string {
    return path.join(ticketDir, TRANSACTION_FILENAME);
}

function decodeTransaction(ticketDir: string, indexPath: string): EngineTransaction | undefined {
    const raw = readRegularFileIfExists(transactionFilePath(ticketDir), MAX_TRANSACTION_BYTES);
    if (raw === undefined) return undefined;
    let value: unknown;
    try {
        value = JSON.parse(raw);
    } catch {
        throw new Error('Ticket directory has a corrupt pending write transaction; preserve it for recovery');
    }
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
        throw new Error('Ticket directory has a malformed pending write transaction; preserve it for recovery');
    }
    const transaction = value as Partial<EngineTransaction>;
    const expectedIndexTarget = transactionIndexTarget(ticketDir, indexPath);
    if (transaction.schema_version !== 1 || !Array.isArray(transaction.writes)
            || (transaction.writes.length !== 2 && transaction.writes.length !== 3)
            || (transaction.index_target !== undefined
                && (typeof transaction.index_target !== 'string'
                    || transaction.index_target !== expectedIndexTarget))
            || (transaction.index_target === undefined
                && expectedIndexTarget !== 'store:_index.json')) {
        throw new Error('Ticket directory has an unsupported pending write transaction; preserve it for recovery');
    }
    const names = new Set<string>();
    for (const candidate of transaction.writes) {
        if (!candidate || typeof candidate !== 'object'
                || typeof candidate.name !== 'string'
                || typeof candidate.content !== 'string'
                || typeof candidate.sha256 !== 'string'
                || (!/^ticket-\d+\.json$/.test(candidate.name)
                    && candidate.name !== '_index.json' && candidate.name !== AUDIT_FILENAME)
                || names.has(candidate.name)
                || !/^[a-f0-9]{64}$/.test(candidate.sha256)) {
            throw new Error('Ticket directory has a malformed pending write transaction; preserve it for recovery');
        }
        names.add(candidate.name);
        let content: Buffer;
        try {
            content = Buffer.from(candidate.content, 'base64');
        } catch {
            throw new Error('Ticket directory has a malformed pending write transaction; preserve it for recovery');
        }
        if (content.toString('base64') !== candidate.content
                || content.length > MAX_TRANSACTION_BYTES
                || crypto.createHash('sha256').update(content).digest('hex') !== candidate.sha256) {
            throw new Error('Ticket directory has a corrupt pending write transaction; preserve it for recovery');
        }
    }
    if (!names.has('_index.json')
            || (transaction.writes.length === 3 && !names.has(AUDIT_FILENAME))
            || (transaction.writes.length === 2 && names.has(AUDIT_FILENAME))
            || ![...names].some(name => /^ticket-\d+\.json$/.test(name))) {
        throw new Error('Ticket directory has an incomplete pending write transaction; preserve it for recovery');
    }
    return transaction as EngineTransaction;
}

function applyTransaction(
    ticketDir: string,
    indexPath: string,
    transaction: EngineTransaction,
): void {
    for (const write of transaction.writes) {
        const bytes = Buffer.from(write.content, 'base64');
        if (crypto.createHash('sha256').update(bytes).digest('hex') !== write.sha256) {
            throw new Error('Pending ticket-store transaction failed its content digest');
        }
        const destination = write.name === '_index.json'
            ? indexPath
            : path.join(ticketDir, write.name);
        atomicWriteFile(destination, bytes.toString('utf-8'), 0o666);
    }
    syncDirectory(ticketDir);
    fs.unlinkSync(transactionFilePath(ticketDir));
    syncDirectory(ticketDir);
}

function recoverPendingTransaction(ticketDir: string, indexPath: string): void {
    if (!decodeTransaction(ticketDir, indexPath)) return;
    withLock(ticketDir, indexPath, () => undefined);
}

function commitTicketMutation(
    ticketDir: string,
    indexPath: string,
    ticket: Ticket,
    operation: Exclude<AuditOperation, 'baseline'>,
    options: { appendAudit?: boolean } = {},
): void {
    if (decodeTransaction(ticketDir, indexPath)) {
        throw new Error('Ticket directory has an unresolved write transaction; retry recovery before writing');
    }
    const currentAudit = readAuditLog(ticketDir);
    const auditStatus = verifyAuditEntries(currentAudit);
    if (!auditStatus.valid) {
        throw new Error(`Audit log is invalid: ${auditStatus.messages.join('; ')}`);
    }
    const index = readIndex(indexPath);
    const existing = index.tickets.find(entry => entry.number === ticket.number);
    const replacement = {
        number: ticket.number,
        file_path: ticketFileName(ticket.number),
        status: ticket.status,
        area: ticket.area,
    };
    if (existing) {
        Object.assign(existing, replacement);
    } else {
        index.tickets.push(replacement);
    }
    index.updated_at = new Date().toISOString();
    const nextAudit = options.appendAudit === false
        ? currentAudit
        : [...currentAudit, makeAuditEntry(operation, ticket.number)];
    const values = [
        {
            name: ticketFileName(ticket.number),
            content: JSON.stringify({ ...ticket }, null, 2),
        },
        {
            name: '_index.json',
            content: JSON.stringify(index, null, 2),
        },
    ];
    if (options.appendAudit !== false) {
        values.push({
            name: AUDIT_FILENAME,
            content: JSON.stringify(nextAudit, null, 2),
        });
    }
    const transaction: EngineTransaction = {
        schema_version: 1,
        index_target: transactionIndexTarget(ticketDir, indexPath),
        writes: values.map(value => {
            const bytes = Buffer.from(value.content, 'utf-8');
            return {
                name: value.name,
                content: bytes.toString('base64'),
                sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
            };
        }),
    };
    const serializedTransaction = JSON.stringify(transaction);
    if (Buffer.byteLength(serializedTransaction, 'utf-8') > MAX_TRANSACTION_BYTES) {
        throw new Error(
            `Ticket-store transaction exceeds the ${MAX_TRANSACTION_BYTES}-byte recovery limit`,
        );
    }
    atomicWriteFile(
        transactionFilePath(ticketDir),
        serializedTransaction,
        0o600,
    );
    applyTransaction(ticketDir, indexPath, transaction);
}

function readOpenedRegularFile(fd: number, label: string): string {
    const info = fs.fstatSync(fd);
    if (!info.isFile()) {
        throw new Error(`Refusing non-regular store entry: ${label}`);
    }
    return fs.readFileSync(fd, 'utf-8');
}

/** Validate a private archive inode and recover only its matching temporary hard link. */
function validatePrivateArchiveLinks(
    archiveFd: number,
    archiveDirectoryFd: number,
    expectedContents: string,
    observedContents: string,
    ownerUid: number,
): void {
    const archive = fs.fstatSync(archiveFd);
    if (!archive.isFile() || archive.uid !== ownerUid || (archive.mode & 0o777) !== 0o600
            || observedContents !== expectedContents) {
        throw new Error('existing private evidence archive is unsafe or does not match');
    }
    if (archive.nlink === 1) return;

    const directoryPath = `/proc/self/fd/${archiveDirectoryFd}`;
    const aliases: Array<{ name: string; pid: number }> = [];
    for (const name of fs.readdirSync(directoryPath)) {
        const match = /^\.ticket-054-evidence\.(\d+)\.[a-f0-9]+\.tmp$/.exec(name);
        if (!match) continue;
        const aliasPath = `${directoryPath}/${name}`;
        const alias = fs.lstatSync(aliasPath);
        if (alias.isSymbolicLink() || !alias.isFile() || alias.dev !== archive.dev
                || alias.ino !== archive.ino) continue;
        let aliasFd = -1;
        let aliasContents: string | undefined;
        try {
            aliasFd = fs.openSync(aliasPath,
                fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
            const openedAlias = fs.fstatSync(aliasFd);
            if (openedAlias.dev !== alias.dev || openedAlias.ino !== alias.ino) {
                throw new Error('private evidence temporary link changed while opening');
            }
            aliasContents = readOpenedRegularFile(aliasFd, name);
        } finally {
            if (aliasFd >= 0) fs.closeSync(aliasFd);
        }
        if (alias.uid !== ownerUid || (alias.mode & 0o777) !== 0o600
                || aliasContents !== expectedContents) {
            throw new Error('private evidence temporary link is unsafe');
        }
        aliases.push({ name, pid: Number(match[1]) });
    }
    if (archive.nlink !== aliases.length + 1 || aliases.length !== 1) {
        throw new Error('private evidence archive has unexpected hard links');
    }
    let writerAlive = true;
    try {
        process.kill(aliases[0].pid, 0);
    } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ESRCH') writerAlive = false;
        else if ((error as NodeJS.ErrnoException).code !== 'EPERM') throw error;
    }
    if (!writerAlive) {
        fs.unlinkSync(`${directoryPath}/${aliases[0].name}`);
        fs.fsyncSync(archiveDirectoryFd);
        if (fs.fstatSync(archiveFd).nlink !== 1) {
            throw new Error('orphaned private evidence link recovery was incomplete');
        }
    }
}

/** Compute SHA-256 of the canonical JSON (no whitespace) of an entry's non-hash fields. */
function entryHash(entry: Omit<AuditEntry, 'hash'>): string {
    const { timestamp, operation, ticket_number } = entry;
    // Key order is part of the contract: timestamp, operation, ticket_number.
    return crypto.createHash('sha256')
        .update(JSON.stringify({ timestamp, operation, ticket_number }))
        .digest('hex');
}

function makeAuditEntry(operation: AuditOperation, ticketNumber: number, timestamp?: string): AuditEntry {
    const base: Omit<AuditEntry, 'hash'> = {
        timestamp: timestamp ?? new Date().toISOString(),
        operation,
        ticket_number: ticketNumber,
    };
    return { ...base, hash: entryHash(base) };
}

/** Verify all audit entries have valid hashes and non-decreasing timestamps. */
function verifyAuditEntries(entries: AuditEntry[]): AuditStatus {
    if (entries.length === 0) {
        return { valid: true, entries: 0, messages: ['Audit log empty — no write operations recorded yet'] };
    }

    for (let i = 0; i < entries.length; i++) {
        const entry = entries[i];
        const where = `entry #${i + 1}`;

        if (!entry || typeof entry !== 'object') {
            return { valid: false, entries: entries.length, messages: [`Audit ${where} is not an object`] };
        }
        if (typeof entry.timestamp !== 'string' || Number.isNaN(Date.parse(entry.timestamp))) {
            return { valid: false, entries: entries.length, messages: [`Audit ${where} has an invalid timestamp`] };
        }
        if (!AUDIT_OPERATIONS.has(entry.operation)) {
            return { valid: false, entries: entries.length, messages: [`Audit ${where} has an invalid operation '${entry.operation}'`] };
        }
        if (!Number.isInteger(entry.ticket_number) || entry.ticket_number <= 0) {
            return { valid: false, entries: entries.length, messages: [`Audit ${where} has an invalid ticket number`] };
        }
        if (typeof entry.hash !== 'string' || !/^[0-9a-f]{64}$/.test(entry.hash)) {
            return { valid: false, entries: entries.length, messages: [`Audit ${where} has a malformed hash`] };
        }

        const expected = entryHash({
            timestamp: entry.timestamp,
            operation: entry.operation,
            ticket_number: entry.ticket_number,
        });
        if (entry.hash !== expected) {
            return {
                valid: false,
                entries: entries.length,
                messages: [`Audit hash mismatch at ${where} — entry was manually edited`],
            };
        }

        // Ticket numbers may go backwards (update an older ticket), so order
        // is checked by timestamp only.
        if (i > 0 && Date.parse(entry.timestamp) < Date.parse(entries[i - 1].timestamp)) {
            return { valid: false, entries: entries.length, messages: [`Audit ${where} is older than the previous entry`] };
        }
    }

    return { valid: true, entries: entries.length, messages: [`Audit log intact (${entries.length} entries)`] };
}

function verifyAuditLog(ticketDir: string): AuditStatus {
    let entries: AuditEntry[];
    try {
        entries = readAuditLog(ticketDir);
    } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { valid: false, entries: 0, messages: [`Audit log unreadable/corrupt: ${msg}`] };
    }
    return verifyAuditEntries(entries);
}

// ── Public types ──────────────────────────────────────────────────

/**
 * Acceptance-criterion lifecycle. The status is the single place to track
 * whether a criterion is implemented and whether it has a test, because
 * "tests needed / not needed / created / passing" are all states of the
 * same acceptance criterion.
 *
 *   pending      — not started / nothing verified yet
 *   in-progress  — implementation underway
 *   test-needed  — implemented, verification still required
 *   test-created — a test exists, but has not been confirmed passing
 *   passing      — verified; `evidence` is required
 *   waived       — no test needed/possible; `note` is required
 */
export const ACCEPTANCE_CRITERIA_STATUSES = [
    'pending',
    'in-progress',
    'test-needed',
    'test-created',
    'passing',
    'waived',
] as const;

export type AcceptanceCriterionStatus = typeof ACCEPTANCE_CRITERIA_STATUSES[number];

const AC_STATUS_SET = new Set<string>(ACCEPTANCE_CRITERIA_STATUSES);
const AC_ID_PATTERN = /^[A-Za-z][A-Za-z0-9_-]{0,15}$/;

export interface AcceptanceCriterion {
    /** Stable short id (A1, A2, … or another identifier). Unique per ticket. */
    id: string;
    text: string;
    status: AcceptanceCriterionStatus;
    /** Required when status = 'passing'. Test path/case, command + result, or artifact. */
    evidence?: string;
    /** Required when status = 'waived'. Why no test is needed/possible. */
    note?: string;
}

/** Accepted input for create/update. Bare strings get an auto id and `pending`. */
export interface AcceptanceCriterionInput {
    id?: string;
    text: string;
    status?: AcceptanceCriterionStatus | string;
    evidence?: string;
    note?: string;
}

export type AcceptanceCriteriaInput = Array<string | AcceptanceCriterionInput>;

/**
 * The ticket-level test ledger. `needed` and `created` are the paper trail;
 * `cases` names the concrete cases (automated or observed manually).
 *
 * On update, the three arrays are merged with the existing values rather
 * than replaced, so a later edit cannot silently erase the trail.
 */
export interface TicketTests {
    needed: string[];
    created: string[];
    cases: string[];
}

export type TicketTestsInput = Partial<TicketTests> | string[] | null;

export interface CreateTicketParams {
    area?: string;
    type?: string;
    title: string;
    objective?: string;
    /** At least one is required on create. */
    acceptance_criteria: AcceptanceCriteriaInput;
    tests?: TicketTestsInput;
    // Model tracking fields
    suggested_model?: string;
    estimated_models?: { model: string; subtask_hint: string }[];
    estimated_model?: string;
    // Other extended fields
    estimate?: number;
    priority?: 'trivial' | 'minor' | 'major' | 'critical';
    labels?: string[];
    parent?: number;
    is_epic?: boolean;
    assigned_to?: string;
    spans?: { start: string; end: string };
    comments?: { timestamp: string; author: string; body: string }[];
}

export type TicketPatch =
    Partial<Omit<Ticket, 'id' | 'file_path' | 'number' | 'acceptance_criteria' | 'tests'>> & {
        /** Replaces the acceptance-criteria array. Use the CLI id flags to patch in place. */
        acceptance_criteria?: AcceptanceCriteriaInput;
        /** Arrays are merged with the existing ledger on update. */
        tests?: TicketTestsInput;
    };

export interface Ticket {
    id?: number;
    file_path: string;
    number: number;
    area: string;
    type: 'spike' | 'feature' | 'bug' | 'improvement' | 'doc' | 'infra';
    status: 'draft' | 'active' | 'resolved' | 'archived';
    title?: string;
    objective?: string;
    created_at?: string;
    updated_at?: string;
    priority?: 'trivial' | 'minor' | 'major' | 'critical';
    /** Every ticket must carry at least one criterion. */
    acceptance_criteria?: AcceptanceCriterion[];
    /** Every ticket must carry the test ledger (arrays may be empty). */
    tests?: TicketTests;
    // Model tracking fields (per DECISIONS.md E)
    suggested_model?: string;
    estimated_models?: { model: string; subtask_hint: string }[];
    models_used?: { model: string; thinking_time_seconds: number; idle_time_seconds: number; cost_estimate_usd: number; context_window_used_pct: number }[];
    // Other extended fields
    estimated_model?: string;
    estimate?: number;
    labels?: string[];
    links?: { target: number; type: string }[];
    subtickets?: { id: number; title: string; status: string }[];
    notes?: string;
    comments?: { timestamp: string; author: string; body: string }[];
    attachments?: string[];
    spans?: { start: string; end: string };
    assigned_to?: string;
    parent?: number;
    is_epic?: boolean;
    blocked_by?: number[];
    dependencies?: number[];
    [key: string]: unknown;
}

export interface TicketEngine {
    ticketDir: string;
    indexPath: string;

    create(params: CreateTicketParams): Ticket;
    list(area?: string, status?: string): Ticket[];
    update(number: number, patch: TicketPatch): Ticket | undefined;
    /** One-time, ticket-054-specific privacy correction; never returns archived raw case data. */
    reconcileTicket054FingerprintCase(privateArchivePath: string, authorizedCaseSha256: string): Ticket;
    archive(number: number): Ticket | undefined;
    validate(): ValidateResult;
    getEnforcement(): EnforcementResult;
    /** All audit entries, oldest first. Throws if the log is corrupt. */
    getAuditLog(): AuditEntry[];
    /**
     * Merge another branch's audited entries into this log, preserving the
     * append-only history. Entries are de-duplicated and re-ordered by
     * timestamp, then the merged log is verified before it is written.
     */
    mergeAuditLog(entries: AuditEntry[]): { added: number; total: number };
    /** Adopt un-audited ticket files as `baseline` entries. Idempotent.
     *  Returns only the entries added by this call. Refuses if the audit
     *  log is already invalid. */
    baseline(): AuditEntry[];
}

function validateType(type: unknown): void {
    if (typeof type !== 'string' || !VALID_TYPES.has(type)) {
        throw new Error(`Invalid ticket type '${type}'. Must be one of: spike, feature, bug, improvement, doc, infra`);
    }
}

function normalizeStringList(value: unknown, field: string): string[] {
    if (value === undefined || value === null) return [];
    if (!Array.isArray(value)) {
        throw new Error(`${field} must be an array of strings`);
    }
    const seen = new Set<string>();
    const out: string[] = [];
    for (const item of value) {
        if (typeof item !== 'string') {
            throw new Error(`${field} must contain only strings`);
        }
        const trimmed = item.trim();
        if (!trimmed) {
            throw new Error(`${field} must not contain empty strings`);
        }
        if (!seen.has(trimmed)) {
            seen.add(trimmed);
            out.push(trimmed);
        }
    }
    return out;
}

function normalizeAcceptanceCriteria(input: unknown): AcceptanceCriterion[] {
    if (!Array.isArray(input)) {
        throw new Error('acceptance_criteria must be an array');
    }
    if (input.length === 0) {
        throw new Error('acceptance_criteria must contain at least one criterion');
    }

    const used = new Set<string>();
    let auto = 1;

    return input.map((raw, index) => {
        let text: unknown;
        let id: string | undefined;
        let status: unknown;
        let evidence: unknown;
        let note: unknown;

        if (typeof raw === 'string') {
            text = raw;
        } else if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
            const obj = raw as Record<string, unknown>;
            text = obj.text;
            id = typeof obj.id === 'string' ? obj.id.trim() : undefined;
            status = obj.status;
            evidence = obj.evidence;
            note = obj.note;
        } else {
            throw new Error(`acceptance_criteria[${index}] must be a string or an object`);
        }

        if (typeof text !== 'string' || !text.trim()) {
            throw new Error(`acceptance_criteria[${index}].text is required`);
        }

        if (id) {
            if (!AC_ID_PATTERN.test(id)) {
                throw new Error(`acceptance_criteria[${index}].id '${id}' is invalid (letters, digits, underscore, hyphen; must start with a letter)`);
            }
            if (used.has(id)) {
                throw new Error(`Duplicate acceptance criterion id '${id}'`);
            }
        } else {
            while (used.has(`A${auto}`)) auto++;
            id = `A${auto++}`;
        }
        used.add(id);

        const statusValue = status === undefined ? 'pending' : status;
        if (typeof statusValue !== 'string' || !AC_STATUS_SET.has(statusValue)) {
            throw new Error(
                `acceptance criterion '${id}' has invalid status '${String(statusValue)}'. ` +
                `Must be one of: ${ACCEPTANCE_CRITERIA_STATUSES.join(', ')}`
            );
        }

        const evidenceValue = typeof evidence === 'string' ? evidence.trim() : '';
        const noteValue = typeof note === 'string' ? note.trim() : '';

        if (statusValue === 'passing' && !evidenceValue) {
            throw new Error(`acceptance criterion '${id}' is passing but has no evidence (test path/case, command, or observed artifact)`);
        }
        if (statusValue === 'waived' && !noteValue) {
            throw new Error(`acceptance criterion '${id}' is waived but has no note explaining why no test is needed`);
        }

        const criterion: AcceptanceCriterion = {
            id,
            text: text.trim(),
            status: statusValue as AcceptanceCriterionStatus,
        };
        if (evidenceValue) criterion.evidence = evidenceValue;
        if (noteValue) criterion.note = noteValue;
        return criterion;
    });
}

function normalizeTests(input: unknown): TicketTests {
    if (input === undefined || input === null) {
        return { needed: [], created: [], cases: [] };
    }
    // A bare array is shorthand for `needed`.
    if (Array.isArray(input)) {
        return { needed: normalizeStringList(input, 'tests.needed'), created: [], cases: [] };
    }
    if (typeof input !== 'object') {
        throw new Error('tests must be an object with needed/created/cases arrays');
    }
    const obj = input as Record<string, unknown>;
    return {
        needed: normalizeStringList(obj.needed, 'tests.needed'),
        created: normalizeStringList(obj.created, 'tests.created'),
        cases: normalizeStringList(obj.cases, 'tests.cases'),
    };
}

/** Merge two test ledgers without dropping existing entries. */
function mergeTests(existing: TicketTests, incoming: TicketTests): TicketTests {
    return {
        needed: normalizeStringList([...existing.needed, ...incoming.needed], 'tests.needed'),
        created: normalizeStringList([...existing.created, ...incoming.created], 'tests.created'),
        cases: normalizeStringList([...existing.cases, ...incoming.cases], 'tests.cases'),
    };
}

function assertAcceptanceCriteriaShape(value: unknown): void {
    if (value === undefined) return;
    if (!Array.isArray(value)) {
        throw new TypeError('ticket.acceptance_criteria must be an array');
    }
    const ids = new Set<string>();
    value.forEach((raw, index) => {
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
            throw new TypeError(`ticket.acceptance_criteria[${index}] must be an object`);
        }
        const obj = raw as Record<string, unknown>;
        if (typeof obj.id !== 'string' || !AC_ID_PATTERN.test(obj.id)) {
            throw new TypeError(`ticket.acceptance_criteria[${index}].id is invalid`);
        }
        if (ids.has(obj.id)) {
            throw new TypeError(`ticket.acceptance_criteria has duplicate id '${obj.id}'`);
        }
        ids.add(obj.id);
        if (typeof obj.text !== 'string' || !obj.text.trim()) {
            throw new TypeError(`ticket.acceptance_criteria[${index}].text is required`);
        }
        if (typeof obj.status !== 'string' || !AC_STATUS_SET.has(obj.status)) {
            throw new TypeError(`ticket.acceptance_criteria[${index}].status is invalid`);
        }
    });
}

function assertTestsShape(value: unknown): void {
    if (value === undefined) return;
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
        throw new TypeError('ticket.tests must be an object');
    }
    const obj = value as Record<string, unknown>;
    for (const key of ['needed', 'created', 'cases'] as const) {
        if (obj[key] === undefined) continue;
        if (!Array.isArray(obj[key]) || (obj[key] as unknown[]).some(v => typeof v !== 'string')) {
            throw new TypeError(`ticket.tests.${key} must be an array of strings`);
        }
    }
}

function assertTransition(from: string, to: string): void {
    const targets = STATUS_TRANSITIONS[from];
    if (targets && !targets.includes(to)) {
        throw new Error(`Cannot transition '${from}' -> '${to}'`);
    }
    if (!targets) {
        throw new Error(`Status '${from}' is terminal — no outgoing transitions allowed`);
    }
}

function validateData(data: Record<string, unknown> | Ticket): void {
    if (typeof data.number !== 'number') throw new TypeError('ticket.number missing');
    // Empty area is the established default for tickets created without an
    // explicit area; it remains a valid, filterable "unassigned" area.
    if (typeof data.area !== 'string') throw new TypeError('ticket.area must be a string');
    if (!VALID_TYPES.has(data.type as string)) throw new TypeError(`Invalid type '${data.type}'`);
    if (typeof data.status !== 'string') throw new TypeError('ticket.status missing');
    if (typeof data.title !== 'string' || !data.title) throw new TypeError('ticket.title required');
    assertAcceptanceCriteriaShape(data.acceptance_criteria);
    assertTestsShape(data.tests);
}

function ticketFileName(number: number): string {
    return `ticket-${String(number).padStart(3, '0')}.json`;
}

function detectOrphanFiles(ticketDir: string): string[] {
    const auditedNumbers = new Set(tryReadAuditLog(ticketDir).map(e => e.ticket_number));
    const files = fs.readdirSync(ticketDir).filter(f => /^ticket-\d+\.json$/.test(f));
    const orphanFiles: string[] = [];
    for (const file of files) {
        const num = parseInt(file.match(/\d+/)![0], 10);
        if (!auditedNumbers.has(num)) {
            orphanFiles.push(path.join(ticketDir, file));
        }
    }
    return orphanFiles;
}

/**
 * Check the acceptance-criteria + test-ledger policy for every ticket.
 *
 * Errors fail `validate` (missing fields, invalid status, `passing` with no
 * evidence, `waived` with no note). Warnings surface drift but do not block:
 * a test-needed criterion with an empty `needed` list, a created/passing
 * criterion with no test in `created`, or a resolved ticket with unverified
 * criteria.
 */
function checkQuality(ticketDir: string): QualityResult {
    const issues: QualityIssue[] = [];
    const files = fs.readdirSync(ticketDir)
        .filter(f => /^ticket-\d+\.json$/.test(f))
        .sort();

    for (const file of files) {
        const number = parseInt(file.match(/\d+/)![0], 10);
        let data: Ticket;
        try {
            data = JSON.parse(readRegularFile(path.join(ticketDir, file))) as Ticket;
        } catch {
            issues.push({
                ticket_number: number,
                field: 'acceptance_criteria',
                severity: 'error',
                message: 'Ticket file is not valid JSON',
            });
            continue;
        }

        const criteria = data.acceptance_criteria;
        if (!Array.isArray(criteria) || criteria.length === 0) {
            issues.push({
                ticket_number: number,
                field: 'acceptance_criteria',
                severity: 'error',
                message: 'Missing acceptance_criteria (at least one criterion is required)',
            });
        } else {
            const ids = new Set<string>();
            criteria.forEach((raw, index) => {
                const label = raw && typeof raw === 'object' && typeof raw.id === 'string'
                    ? raw.id
                    : `#${index + 1}`;
                if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
                    issues.push({
                        ticket_number: number,
                        field: 'acceptance_criteria',
                        severity: 'error',
                        message: `Criterion ${label} is not an object`,
                    });
                    return;
                }
                const ac = raw as unknown as Record<string, unknown>;
                if (typeof ac.id !== 'string' || !AC_ID_PATTERN.test(ac.id)) {
                    issues.push({
                        ticket_number: number,
                        field: 'acceptance_criteria',
                        severity: 'error',
                        message: `Criterion ${label} has a missing or invalid id`,
                    });
                } else if (ids.has(ac.id)) {
                    issues.push({
                        ticket_number: number,
                        field: 'acceptance_criteria',
                        severity: 'error',
                        message: `Duplicate acceptance criterion id '${ac.id}'`,
                    });
                } else {
                    ids.add(ac.id);
                }
                if (typeof ac.text !== 'string' || !ac.text.trim()) {
                    issues.push({
                        ticket_number: number,
                        field: 'acceptance_criteria',
                        severity: 'error',
                        message: `Criterion ${label} has no text`,
                    });
                }
                if (typeof ac.status !== 'string' || !AC_STATUS_SET.has(ac.status)) {
                    issues.push({
                        ticket_number: number,
                        field: 'acceptance_criteria',
                        severity: 'error',
                        message: `Criterion ${label} has invalid status '${String(ac.status)}'`,
                    });
                }
                if (ac.status === 'passing' && (typeof ac.evidence !== 'string' || !ac.evidence.trim())) {
                    issues.push({
                        ticket_number: number,
                        field: 'acceptance_criteria',
                        severity: 'error',
                        message: `Criterion ${label} is passing but has no evidence`,
                    });
                }
                if (ac.status === 'waived' && (typeof ac.note !== 'string' || !ac.note.trim())) {
                    issues.push({
                        ticket_number: number,
                        field: 'acceptance_criteria',
                        severity: 'error',
                        message: `Criterion ${label} is waived but has no note`,
                    });
                }
            });
        }

        if (!data.tests || typeof data.tests !== 'object' || Array.isArray(data.tests)) {
            issues.push({
                ticket_number: number,
                field: 'tests',
                severity: 'error',
                message: 'Missing tests ledger (needed/created/cases arrays are required)',
            });
        } else {
            const tests = data.tests as unknown as Record<string, unknown>;
            for (const key of ['needed', 'created', 'cases'] as const) {
                if (!Array.isArray(tests[key]) || (tests[key] as unknown[]).some(v => typeof v !== 'string')) {
                    issues.push({
                        ticket_number: number,
                        field: 'tests',
                        severity: 'error',
                        message: `tests.${key} must be an array of strings`,
                    });
                }
            }

            if (Array.isArray(criteria)) {
                const needed = Array.isArray(tests.needed) ? tests.needed.length : 0;
                const created = Array.isArray(tests.created) ? tests.created.length : 0;
                for (const ac of criteria) {
                    if (!ac || typeof ac !== 'object') continue;
                    if (ac.status === 'test-needed' && needed === 0) {
                        issues.push({
                            ticket_number: number,
                            field: 'tests',
                            severity: 'warning',
                            message: `Criterion ${ac.id} is test-needed but tests.needed is empty`,
                        });
                    }
                    if ((ac.status === 'test-created' || ac.status === 'passing') && created === 0) {
                        issues.push({
                            ticket_number: number,
                            field: 'tests',
                            severity: 'warning',
                            message: `Criterion ${ac.id} is ${ac.status} but tests.created is empty`,
                        });
                    }
                }
            }
        }

        if (data.status === 'resolved' && Array.isArray(criteria)) {
            const unverified = criteria.filter(ac =>
                ac && typeof ac === 'object' && ac.status !== 'passing' && ac.status !== 'waived'
            );
            if (unverified.length > 0) {
                issues.push({
                    ticket_number: number,
                    field: 'acceptance_criteria',
                    severity: 'warning',
                    message: `Ticket is resolved but ${unverified.length} criterion/criteria are not passing or waived`,
                });
            }
        }
    }

    return {
        ok: !issues.some(issue => issue.severity === 'error'),
        tickets_checked: files.length,
        issues,
    };
}

// ────────────────────────────── engine ──────────────────────────────

export function createTicketEngine({
    ticketDir: requestedTicketDir,
    indexPath: requestedIndexPath,
    displayTicketDir,
}: {
    ticketDir: string;
    indexPath: string;
    displayTicketDir?: string;
}): TicketEngine {
    assertPathHasNoParentTraversal(requestedTicketDir, 'Ticket directory path');
    assertPathHasNoParentTraversal(requestedIndexPath, 'Ticket index path');
    const requestedTicketPath = path.resolve(requestedTicketDir);
    const requestedIndexPathAbsolute = path.resolve(requestedIndexPath);
    // Ordinary paths retain canonical I/O and recovery identity. The native
    // caller's procfs paths must stay descriptor-anchored across renames.
    const ticketDir = isDescriptorAnchoredPath(requestedTicketPath)
        ? requestedTicketPath
        : resolvePathWithMissingSuffix(requestedTicketPath);
    const indexPath = isDescriptorAnchoredPath(requestedIndexPathAbsolute)
        ? requestedIndexPathAbsolute
        : path.resolve(
            resolvePathWithMissingSuffix(path.dirname(requestedIndexPathAbsolute)),
            path.basename(requestedIndexPathAbsolute),
        );
    assertIndexPathDoesNotCollide(ticketDir, indexPath);
    isRegularFile(indexPath);
    fs.mkdirSync(ticketDir, { recursive: true });
    fs.mkdirSync(path.dirname(indexPath), { recursive: true });
    assertIndexPathDoesNotCollide(ticketDir, indexPath);
    isRegularFile(indexPath);
    recoverPendingTransaction(ticketDir, indexPath);

    // Guard against missing/corrupt index → auto-reconstruct from disk.
    // Corruption includes JSON parse failures from an unresolved merge.
    function indexIsUsable(): boolean {
        try {
            const sanity = readIndex(indexPath);
            return Boolean(sanity && sanity.schemaVersion);
        } catch {
            return false;
        }
    }

    if (!fs.existsSync(indexPath) || !indexIsUsable()) {
        writeFromScratch();
    }

    function writeFromScratch(): void {
        withLock(ticketDir, indexPath, () => {
            if (isRegularFile(indexPath) && indexIsUsable()) return;
            const rebuilt = reconstructIndex(ticketDir);
            writeIndex(indexPath, { ...rebuilt });
        });
    }

    function nextNumber(): number {
        const idx = readIndex(indexPath);
        return idx.tickets.length ? Math.max(...idx.tickets.map(e => e.number)) + 1 : 1;
    }

    return {
        ticketDir,
        indexPath,

        create(params: CreateTicketParams): Ticket {
            const area       = params.area          || '';
            const typeRaw     = params.type;
            let   typeVal: Ticket['type'] = 'feature';

            if (typeRaw) {
                validateType(typeRaw);
                typeVal = typeRaw as Ticket['type'];
            }

            if (params.acceptance_criteria === undefined || params.acceptance_criteria === null) {
                throw new Error('acceptance_criteria is required: every ticket must have at least one criterion');
            }
            const acceptanceCriteria = normalizeAcceptanceCriteria(params.acceptance_criteria);
            const tests = normalizeTests(params.tests);

            return withLock(ticketDir, indexPath, () => {
                const now  = new Date().toISOString();
                const num  = nextNumber();
                const file = path.join(ticketDir, ticketFileName(num));

                const ticket: Ticket = {
                    id: num,
                    file_path: path.join(displayTicketDir ?? requestedTicketDir, ticketFileName(num)),
                    number:    num,
                    area,
                    type:     typeVal,
                    status:   'draft',
                    title:    params.title,
                    objective: params.objective || '',
                    created_at: now,
                    updated_at: now,
                    acceptance_criteria: acceptanceCriteria,
                    tests,
                    // Model tracking fields
                    suggested_model: params.suggested_model,
                    estimated_models: params.estimated_models,
                    estimated_model: params.estimated_model,
                    // Other extended fields
                    estimate: params.estimate,
                    priority: params.priority,
                    labels: params.labels,
                    parent: params.parent,
                    is_epic: params.is_epic,
                    assigned_to: params.assigned_to,
                    spans: params.spans,
                    comments: params.comments,
                    models_used: [],
                };

                // Enforcement: persist + audit inside one locked write window.
                commitTicketMutation(ticketDir, indexPath, ticket, 'create');

                return ticket;
            });
        },

        list(area?: string, status?: string): Ticket[] {
            const idx = readIndex(indexPath);
            let entries = [...idx.tickets];

            if (area)   entries = entries.filter(e => e.area === area);
            if (status) {
                // When filtering by a specific non-draft status, only return matching files
                // When filtering for 'draft', include all drafts (may be missing from disk)
                if (status === 'draft') {
                    entries = entries.filter(e => e.status === 'draft');
                } else {
                    entries = entries.filter(e => e.status === status);
                }
            }

            return entries
                .map(e => {
                    const raw = readRegularFileIfExists(
                        path.join(ticketDir, ticketFileName(e.number)));
                    if (raw === undefined) return undefined;
                    const data: Ticket = JSON.parse(raw);
                    validateData(data);
                    return data;
                })
                .filter((ticket): ticket is Ticket => ticket !== undefined);
        },

        update(number: number, patch: TicketPatch): Ticket | undefined {
            const file = path.join(ticketDir, ticketFileName(number));
            if (!isRegularFile(file)) return undefined;

            return withLock(ticketDir, indexPath, () => {
                const raw      = readRegularFile(file);
                const data:    Ticket              = JSON.parse(raw);
                validateData(data);

                if (patch.status && patch.status !== data.status) {
                    const newStatus = patch.status as string;
                    assertTransition(data.status, newStatus);
                }

                // Normalise policy fields before assignment. ACs replace the
                // array; test ledger arrays merge so the trail is append-only.
                const normalized: Record<string, unknown> = { ...patch };
                if (patch.acceptance_criteria !== undefined) {
                    normalized.acceptance_criteria = normalizeAcceptanceCriteria(patch.acceptance_criteria);
                }
                if (patch.tests !== undefined) {
                    normalized.tests = mergeTests(normalizeTests(data.tests), normalizeTests(patch.tests));
                }

                for (const key of Object.keys(normalized)) {
                    if (normalized[key] != null &&
                        key !== 'id'          &&
                        key !== 'file_path'   &&
                        key !== 'number')
                    {
                        (data as unknown as Record<string, unknown>)[key] = normalized[key];
                    }
                }

                data.updated_at = new Date().toISOString();

                // Enforcement: persist + audit inside one locked write window.
                commitTicketMutation(ticketDir, indexPath, data, 'update');

                return data;
            });
        },

        reconcileTicket054FingerprintCase(privateArchivePath: string, authorizedCaseSha256: string): Ticket {
            const number = 54;
            if (typeof privateArchivePath !== 'string' || !path.isAbsolute(privateArchivePath)
                    || !/^[a-f0-9]{64}$/.test(authorizedCaseSha256)) {
                throw new Error('private evidence archive path must be absolute');
            }
            const resolvedTicketDir = fs.realpathSync(ticketDir);
            const { execFileSync } = require('child_process') as typeof import('child_process');
            const repoRoot = fs.realpathSync(execFileSync('git', ['-C', resolvedTicketDir,
                'rev-parse', '--show-toplevel'], { encoding: 'utf-8' }).trim());
            const resolvedArchive = path.resolve(privateArchivePath);
            const archiveParentPath = path.dirname(resolvedArchive);
            const realArchiveParent = fs.realpathSync(archiveParentPath);
            if (realArchiveParent !== archiveParentPath) {
                throw new Error('private evidence archive path contains a symlink');
            }
            const relativeArchive = path.relative(repoRoot, realArchiveParent);
            if (relativeArchive === '' || (!relativeArchive.startsWith(`..${path.sep}`)
                    && relativeArchive !== '..' && !path.isAbsolute(relativeArchive))) {
                throw new Error('private evidence archive must be outside the repository');
            }
            const homePath = path.resolve(os.homedir());
            const home = fs.realpathSync(homePath);
            if (home !== homePath) throw new Error('owner home path is not canonical');
            const relativeHome = path.relative(home, realArchiveParent);
            if (relativeHome === '' || relativeHome === '..' || relativeHome.startsWith(`..${path.sep}`)
                    || path.isAbsolute(relativeHome)) {
                throw new Error('private evidence archive must be under the owner home');
            }
            const uid = typeof process.getuid === 'function' ? process.getuid() : -1;
            const privateDirectories = [home];
            let directoryPath = home;
            const components = relativeHome.split(path.sep);
            for (const component of components) {
                directoryPath = path.join(directoryPath, component);
                privateDirectories.push(directoryPath);
            }
            for (const directory of privateDirectories) {
                const info = fs.lstatSync(directory);
                const expectedMode = directory === realArchiveParent ? 0o700 : undefined;
                if (!info.isDirectory() || info.isSymbolicLink() || info.uid !== uid
                        || (info.mode & 0o022) !== 0
                        || (expectedMode !== undefined && (info.mode & 0o777) !== expectedMode)) {
                    throw new Error('private evidence ancestry is not owner-controlled');
                }
            }

            const archiveDirectoryFd = fs.openSync(realArchiveParent,
                fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
            const archivePath = `/proc/self/fd/${archiveDirectoryFd}/${path.basename(resolvedArchive)}`;

            const file = path.join(ticketDir, ticketFileName(number));
            try {
                return withLock(ticketDir, indexPath, () => {
                const raw = readRegularFile(file);
                const data: Ticket = JSON.parse(raw);
                validateData(data);
                if (data.number !== number) throw new Error('ticket-054 persisted identity mismatch');
                if (!data.tests) throw new Error('ticket-054 test ledger is missing');
                const initialAuditStatus = verifyAuditLog(ticketDir);
                if (!initialAuditStatus.valid) throw new Error('audit log is invalid');
                const cases = data.tests.cases;
                const marker = 'OWNER-REPORTED HOST-KEY FINGERPRINT CHECK (2026-11-12; post-failure state):';
                const sanitized = 'OWNER-REPORTED HOST-KEY CHECK (2026-11-12; post-failure state): '
                    + 'expected persistent host-key vs pinned known_hosts comparison: MATCH. '
                    + 'Guest-disk active public host-key fingerprint: UNKNOWN (guestfish unavailable). '
                    + 'No guest mismatch/root-cause inference or M1a acceptance; exact private evidence '
                    + 'is retained outside the repository.';
                const matches = cases.map((value, index) => ({ value, index }))
                    .filter(({ value }) => value.startsWith(marker));
                if (matches.length === 0) {
                    let existingFd = -1;
                    try {
                        existingFd = fs.openSync(archivePath,
                            fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
                    } catch (error) {
                        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
                    }
                    if (existingFd >= 0) {
                        try {
                            const archivedContents = readOpenedRegularFile(existingFd, path.basename(archivePath));
                            const archived = JSON.parse(archivedContents);
                            if (archived.ticket_number === number
                                && typeof archived.evidence === 'string'
                                && crypto.createHash('sha256').update(archived.evidence).digest('hex')
                                    === authorizedCaseSha256
                                && cases.filter(value => value === sanitized).length === 1) {
                                // Cleanup is a mutation: do not permit it until the persisted
                                // identity, private authorization digest, and sanitized state
                                // have all been verified.
                                validatePrivateArchiveLinks(existingFd, archiveDirectoryFd,
                                    archivedContents, archivedContents, uid);
                                const auditStatus = verifyAuditLog(ticketDir);
                                if (!auditStatus.valid) throw new Error('audit log is invalid');
                                const auditEntries = readAuditLog(ticketDir);
                                const matchingAuditEvent = auditEntries.some(entry => entry.ticket_number === number
                                        && entry.operation === 'privacy-redaction'
                                        && entry.hash === entryHash({
                                            timestamp: entry.timestamp,
                                            operation: entry.operation,
                                            ticket_number: entry.ticket_number,
                                        }));
                                const index = readIndex(indexPath);
                                const indexed = index.tickets.find(entry => entry.number === number);
                                const indexNeedsRepair = !indexed
                                    || indexed.file_path !== ticketFileName(number)
                                    || indexed.status !== data.status || indexed.area !== data.area;
                                if (indexNeedsRepair || !matchingAuditEvent) {
                                    commitTicketMutation(
                                        ticketDir,
                                        indexPath,
                                        data,
                                        'privacy-redaction',
                                        { appendAudit: !matchingAuditEvent },
                                    );
                                }
                                return data;
                            }
                        } finally {
                            fs.closeSync(existingFd);
                        }
                    }
                    throw new Error('the exact ticket-054 fingerprint observation was not found');
                }
                const originalCase = matches[0]?.value;
                if (matches.length !== 1 || !originalCase
                        || crypto.createHash('sha256').update(originalCase).digest('hex')
                            !== authorizedCaseSha256) {
                    throw new Error('ticket-054 fingerprint observation is not uniquely identifiable');
                }

                const archivedContent = JSON.stringify({
                    ticket_number: number,
                    evidence: originalCase,
                }, null, 2) + '\n';
                let existingFd = -1;
                try {
                    existingFd = fs.openSync(archivePath,
                        fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
                } catch (error) {
                    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
                }
                if (existingFd >= 0) {
                    try {
                        validatePrivateArchiveLinks(existingFd, archiveDirectoryFd,
                                archivedContent, readOpenedRegularFile(
                                    existingFd, path.basename(archivePath)), uid);
                        fs.fsyncSync(existingFd);
                    } finally {
                        fs.closeSync(existingFd);
                    }
                    fs.fsyncSync(archiveDirectoryFd);
                } else {
                    const temporaryName = `.ticket-054-evidence.${process.pid}.${crypto.randomBytes(8).toString('hex')}.tmp`;
                    const temporaryPath = `/proc/self/fd/${archiveDirectoryFd}/${temporaryName}`;
                    let archiveFd = -1;
                    try {
                        archiveFd = fs.openSync(temporaryPath, fs.constants.O_WRONLY | fs.constants.O_CREAT
                            | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
                        fs.fchmodSync(archiveFd, 0o600);
                        fs.writeFileSync(archiveFd, archivedContent, 'utf-8');
                        fs.fsyncSync(archiveFd);
                        if (archiveFd >= 0) fs.closeSync(archiveFd);
                        archiveFd = -1;
                        try {
                            // A hard-link publication is atomic and fails if any concurrent
                            // operation has already claimed the destination; unlike rename,
                            // it can never replace existing private evidence.
                            fs.linkSync(temporaryPath, archivePath);
                        } catch (error) {
                            if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
                            const racedFd = fs.openSync(archivePath,
                                fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
                            try {
                                validatePrivateArchiveLinks(racedFd, archiveDirectoryFd,
                                    archivedContent, readOpenedRegularFile(
                                        racedFd, path.basename(archivePath)), uid);
                            } finally {
                                fs.closeSync(racedFd);
                            }
                        }
                        fs.unlinkSync(temporaryPath);
                        fs.fsyncSync(archiveDirectoryFd);
                    } catch (error) {
                        if (archiveFd >= 0) fs.closeSync(archiveFd);
                        try { fs.unlinkSync(temporaryPath); } catch { /* retain the primary failure */ }
                        throw error;
                    }
                }

                data.tests.cases[matches[0].index] = sanitized;
                data.updated_at = new Date().toISOString();
                commitTicketMutation(ticketDir, indexPath, data, 'privacy-redaction');
                return data;
                });
            } finally {
                fs.closeSync(archiveDirectoryFd);
            }
        },

        archive(number: number): Ticket | undefined {
            const file = path.join(ticketDir, ticketFileName(number));
            if (!isRegularFile(file)) return undefined;

            return withLock(ticketDir, indexPath, () => {
                const raw     = readRegularFile(file);
                const data: Ticket = JSON.parse(raw);
                validateData(data);

                data.status      = 'archived';
                data.updated_at  = new Date().toISOString();

                // Enforcement: persist + audit inside one locked write window.
                commitTicketMutation(ticketDir, indexPath, data, 'archive');

                return data;
            });
        },

        validate(): ValidateResult {
            const idx = readIndex(indexPath);
            const files = fs.readdirSync(ticketDir).filter(f => /^ticket-\d+\.json$/.test(f));

            const fileNums   = new Set(files.map(f => parseInt(f.match(/\d+/)![0], 10)));
            const indexedNums = idx.tickets.map(e => e.number);

            const missing: number[] = [];
            for (const n of fileNums) {
                if (!indexedNums.includes(n)) missing.push(n);
            }

            const extra: string[] = [];
            for (const entry of idx.tickets) {
                if (!fileNums.has(entry.number)) extra.push(entry.file_path);
            }

            const synced = missing.length === 0 && extra.length === 0;
            const enforcement = this.getEnforcement();
            const quality = checkQuality(ticketDir);

            return {
                synced,
                missing_files: missing.length ? missing.map(n => path.join(ticketDir, ticketFileName(n))) : undefined,
                extra_files: extra.length ? extra : undefined,
                enforcement,
                quality,
                // Policy errors fail validation just like index/audit drift.
                ok: synced && enforcement.enforced && !enforcement.has_orphans && quality.ok,
            };
        },

        getEnforcement(): EnforcementResult {
            const messages: string[] = [];

            // Check 1: Lock state. Missing is normal; stale (dead PID) is a problem.
            const lock = inspectLock(this.ticketDir);
            messages.push(`Lock: ${lock.message}`);

            // Check 2: Audit log hashes and shape. A non-decreasing ticket
            // number is NOT required (updates can target older tickets).
            const audit = verifyAuditLog(this.ticketDir);
            messages.push(...audit.messages);

            // Check 3: Orphan files (on disk but not in audit — flagged for
            // review, never auto-deleted).
            const orphanFiles = detectOrphanFiles(this.ticketDir);
            const hasOrphans = orphanFiles.length > 0;
            if (hasOrphans) {
                messages.push(`⚠️ Orphan files detected (${orphanFiles.length}): on disk but not in audit log — requires human review before any action`);
                for (const f of orphanFiles) {
                    messages.push(`   ↳ ${path.basename(f)}`);
                }
            }

            return {
                enforced: lock.state !== 'stale' && audit.valid,
                has_orphans: hasOrphans,
                orphan_files: orphanFiles,
                lock,
                audit,
                messages,
            };
        },

        getAuditLog(): AuditEntry[] {
            return readAuditLog(this.ticketDir);
        },

        mergeAuditLog(incoming: AuditEntry[]): { added: number; total: number } {
            if (!Array.isArray(incoming)) {
                throw new Error('incoming audit log must be a JSON array');
            }

            return withLock(this.ticketDir, indexPath, () => {
                const current = readAuditLog(this.ticketDir);
                const currentStatus = verifyAuditEntries(current);
                if (!currentStatus.valid) {
                    throw new Error(`Refusing merge: local audit log is invalid (${currentStatus.messages.join('; ')})`);
                }

                const incomingStatus = verifyAuditEntries(incoming);
                if (!incomingStatus.valid) {
                    throw new Error(`Refusing merge: incoming audit log is invalid (${incomingStatus.messages.join('; ')})`);
                }

                const key = (entry: AuditEntry) =>
                    `${entry.timestamp}\u0000${entry.operation}\u0000${entry.ticket_number}\u0000${entry.hash}`;
                const seen = new Set(current.map(key));
                const merged = [...current];
                let added = 0;

                for (const entry of incoming) {
                    const entryKey = key(entry);
                    if (seen.has(entryKey)) continue;
                    seen.add(entryKey);
                    merged.push(entry);
                    added++;
                }

                // Stable sort: equal timestamps keep local entries before incoming ones.
                merged.sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));

                const mergedStatus = verifyAuditEntries(merged);
                if (!mergedStatus.valid) {
                    throw new Error(`Refusing merge: merged audit log is invalid (${mergedStatus.messages.join('; ')})`);
                }

                if (added > 0) {
                    writeAuditLog(this.ticketDir, merged);
                }
                return { added, total: merged.length };
            });
        },

        baseline(): AuditEntry[] {
            return withLock(this.ticketDir, indexPath, () => {
                // Never append to a log we cannot trust.
                const audit = verifyAuditLog(this.ticketDir);
                if (!audit.valid) {
                    throw new Error(`Refusing baseline: audit log is invalid (${audit.messages.join('; ')})`);
                }

                const entries = readAuditLog(this.ticketDir);
                const audited = new Set(entries.map(e => e.ticket_number));
                const files = fs.readdirSync(this.ticketDir)
                    .filter(f => /^ticket-\d+\.json$/.test(f))
                    .sort();

                const added: AuditEntry[] = [];
                const timestamp = new Date().toISOString();
                for (const file of files) {
                    const number = parseInt(file.match(/\d+/)![0], 10);
                    if (audited.has(number)) continue;
                    const entry = makeAuditEntry('baseline', number, timestamp);
                    entries.push(entry);
                    added.push(entry);
                }

                if (added.length > 0) {
                    writeAuditLog(this.ticketDir, entries);
                }
                return added;
            });
        },
    };
}
