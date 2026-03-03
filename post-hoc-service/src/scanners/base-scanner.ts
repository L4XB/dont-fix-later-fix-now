/**
 * Base Scanner Interface
 * Same interface as real_time for consistency
 */

import { exec } from 'child_process';
import { promisify } from 'util';
import { ScannerType, SecurityIssue, Severity } from '../types/index.js';

const execAsync = promisify(exec);

export abstract class BaseScanner {
    abstract scannerType: ScannerType;

    abstract scan(code: string): Promise<SecurityIssue[]>;

    async isAvailable(): Promise<boolean> {
        try {
            await execAsync(`which ${this.scannerType}`);
            return true;
        } catch {
            return false;
        }
    }

    async getVersion(): Promise<string> {
        return 'unknown';
    }

    protected mapSeverity(scannerSeverity: string): Severity {
        const severity = scannerSeverity?.toUpperCase();
        switch (severity) {
            case 'CRITICAL':
                return 'CRITICAL';
            case 'HIGH':
            case 'ERROR':
                return 'HIGH';
            case 'MEDIUM':
            case 'WARNING':
                return 'MEDIUM';
            case 'LOW':
            case 'INFO':
                return 'LOW';
            default:
                return 'MEDIUM';
        }
    }
}
