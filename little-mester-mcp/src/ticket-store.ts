import * as fs from 'fs';
import * as path from 'path';

/** Resolve the one explicitly assigned store used by this protected MCP process. */
export function resolveAssignedTicketDir(raw: string | undefined): string {
    if (typeof raw !== 'string' || raw.length === 0 || !path.isAbsolute(raw)
            || path.resolve(raw) !== raw || raw.includes('\0')
            || raw.includes('\n') || raw.includes('\r')) {
        throw new Error('TICKET_DIR must be an explicit normalized absolute path');
    }

    let info: fs.Stats;
    try {
        info = fs.lstatSync(raw);
    } catch {
        throw new Error('assigned ticket store is unavailable');
    }
    if (!info.isDirectory() || info.isSymbolicLink()) {
        throw new Error('assigned ticket store must be a real directory');
    }

    let resolved: string;
    try {
        resolved = fs.realpathSync(raw);
        fs.accessSync(raw, fs.constants.R_OK | fs.constants.W_OK | fs.constants.X_OK);
    } catch {
        throw new Error('assigned ticket store is inaccessible');
    }
    if (resolved !== raw) {
        throw new Error('assigned ticket store path must not traverse symlinks');
    }
    return resolved;
}

export interface AssignedTicketDirectory {
    /** The user-assigned path, retained for ticket metadata and display. */
    path: string;
    /** A descriptor-anchored path for all ticket-engine filesystem operations. */
    ioPath: string;
    /** Kept open for the lifetime of the MCP process. */
    fd: number;
    /** Refuse operations if the configured pathname no longer names this directory. */
    assertPathStable: () => void;
}

/**
 * Pin the validated store directory so later pathname replacement cannot
 * redirect writes to a different directory or make the engine recreate it.
 * The protected native runtime is Linux and deliberately requires procfs.
 */
export function openAssignedTicketDir(raw: string | undefined): AssignedTicketDirectory {
    const assignedPath = resolveAssignedTicketDir(raw);
    let fd: number | undefined;
    try {
        const before = fs.lstatSync(assignedPath);
        const flags = fs.constants.O_RDONLY
            | fs.constants.O_DIRECTORY
            | fs.constants.O_NOFOLLOW;
        fd = fs.openSync(assignedPath, flags);
        const opened = fs.fstatSync(fd);
        const current = fs.lstatSync(assignedPath);
        const sameDirectory = (left: fs.Stats, right: fs.Stats): boolean =>
            left.isDirectory() && right.isDirectory()
            && left.dev === right.dev && left.ino === right.ino;
        if (!sameDirectory(before, opened) || !sameDirectory(opened, current)
                || fs.realpathSync(assignedPath) !== assignedPath) {
            throw new Error('assigned ticket store changed while being opened');
        }

        const ioPath = `/proc/self/fd/${fd}`;
        if (!sameDirectory(opened, fs.statSync(ioPath))) {
            throw new Error('assigned ticket store cannot be pinned through procfs');
        }
        const assertPathStable = (): void => {
            let named: fs.Stats;
            try {
                named = fs.lstatSync(assignedPath);
                if (!sameDirectory(opened, named)
                        || fs.realpathSync(assignedPath) !== assignedPath) {
                    throw new Error('assigned ticket store path was replaced');
                }
            } catch {
                throw new Error('assigned ticket store path is no longer stable');
            }
        };
        return { path: assignedPath, ioPath, fd, assertPathStable };
    } catch (error) {
        if (fd !== undefined) fs.closeSync(fd);
        if (error instanceof Error && error.message.startsWith('assigned ticket store')) {
            throw error;
        }
        throw new Error('assigned ticket store cannot be pinned safely');
    }
}
