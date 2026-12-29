import * as fs from 'fs';
import * as crypto from 'crypto';
import * as path from 'path';

const SCHEMA_VERSION = 1;
const INDEX_FILENAME = '_index.json';
const FILE_PATTERN = /^ticket-\d+\.json$/;

export interface IndexEntry {
    number: number;
    file_path: string;
    status: string;
    area: string;
}

export interface TicketIndex {
    schemaVersion: number;
    tickets: IndexEntry[];
    updated_at: string;
}

const DEFAULT_INDEX: TicketIndex = {
    schemaVersion: SCHEMA_VERSION,
    tickets: [],
    updated_at: new Date().toISOString(),
};

export function readRegularFile(filePath: string, maxBytes?: number): string {
    const flags = fs.constants.O_RDONLY
        | fs.constants.O_NOFOLLOW
        | fs.constants.O_NONBLOCK;
    const fd = fs.openSync(filePath, flags);
    try {
        const opened = fs.fstatSync(fd);
        if (!opened.isFile() || opened.nlink !== 1) {
            throw new Error(`Refusing unsafe store entry: ${path.basename(filePath)}`);
        }
        if (maxBytes !== undefined && opened.size > maxBytes) {
            throw new Error(`Store entry exceeds the supported size: ${path.basename(filePath)}`);
        }
        const content = fs.readFileSync(fd, 'utf-8');
        const after = fs.fstatSync(fd);
        if ((after.dev !== opened.dev) || (after.ino !== opened.ino)
                || after.size !== opened.size || after.nlink !== 1) {
            throw new Error(`Store entry changed while being read: ${path.basename(filePath)}`);
        }
        return content;
    } finally {
        fs.closeSync(fd);
    }
}

export function readRegularFileIfExists(filePath: string, maxBytes?: number): string | undefined {
    try {
        return readRegularFile(filePath, maxBytes);
    } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
        throw error;
    }
}

export function isRegularFile(filePath: string): boolean {
    let info: fs.Stats;
    try {
        info = fs.lstatSync(filePath);
    } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false;
        throw error;
    }
    if (!info.isFile() || info.isSymbolicLink() || info.nlink !== 1) {
        throw new Error(`Refusing unsafe store entry: ${path.basename(filePath)}`);
    }
    return true;
}

export function readIndex(indexPath: string): TicketIndex {
    const content = readRegularFileIfExists(indexPath);
    if (content === undefined) return DEFAULT_INDEX;
    const parsed = JSON.parse(content) as Partial<TicketIndex>;
    return {
        schemaVersion: parsed.schemaVersion || SCHEMA_VERSION,
        tickets: parsed.tickets || [],
        updated_at: parsed.updated_at || new Date().toISOString(),
    };
}

export function writeIndex(
    indexPath: string,
    index: TicketIndex,
): void {
    fs.mkdirSync(path.dirname(indexPath), { recursive: true });
    const serialized = JSON.stringify({
        ...index,
        updated_at: new Date().toISOString(),
    }, null, 2);
    atomicWriteFile(indexPath, serialized, 0o666);
}

export function atomicWriteFile(filePath: string, contents: string, mode: number): void {
    const directory = path.dirname(filePath);
    let existingMode: number | undefined;
    try {
        const existing = fs.lstatSync(filePath);
        if (!existing.isFile() || existing.isSymbolicLink() || existing.nlink !== 1) {
            throw new Error(`Refusing unsafe replacement target: ${path.basename(filePath)}`);
        }
        existingMode = existing.mode & 0o777;
    } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
    const temporary = path.join(directory,
        `.${path.basename(filePath)}.${process.pid}.${crypto.randomBytes(8).toString('hex')}.tmp`);
    const fd = fs.openSync(temporary, 'wx', mode);
    try {
        if (existingMode !== undefined) fs.fchmodSync(fd, existingMode);
        fs.writeFileSync(fd, contents, 'utf-8');
        fs.fsyncSync(fd);
    } catch (error) {
        fs.closeSync(fd);
        try { fs.unlinkSync(temporary); } catch { /* preserve the primary write failure */ }
        throw error;
    }
    fs.closeSync(fd);
    try {
        fs.renameSync(temporary, filePath);
    } catch (error) {
        try { fs.unlinkSync(temporary); } catch { /* preserve the primary rename failure */ }
        throw error;
    }
    const directoryFd = fs.openSync(directory, 'r');
    try { fs.fsyncSync(directoryFd); } finally { fs.closeSync(directoryFd); }
}

export function scanTicketDir(ticketDir: string): IndexEntry[] {
    if (!fs.existsSync(ticketDir)) return [];
    const files = fs.readdirSync(ticketDir).filter(f => FILE_PATTERN.test(f));
    return files.map(f => ({
        number: parseInt(f.match(/\d+/)?.[0] || '0', 10),
        file_path: f,
        status: 'draft' as string,
        area: '' as string,
    }));
}

export function reconstructIndex(ticketDir: string): TicketIndex {
    const entries = scanTicketDir(ticketDir);
    const tickets = entries.map(e => {
        const filePath = path.join(ticketDir, e.file_path);
        let status = 'draft';
        let area = '';
        const raw = readRegularFileIfExists(filePath);
        if (raw !== undefined) {
            const ticket = JSON.parse(raw);
            status = ticket.status || 'draft';
            area = ticket.area || '';
        }
        return { ...e, status, area };
    });
    return { schemaVersion: SCHEMA_VERSION, tickets, updated_at: new Date().toISOString() };
}
