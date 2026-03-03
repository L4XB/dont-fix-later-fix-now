/**
 * Checkov Scanner
 */

import { exec } from 'child_process';
import { mkdir, unlink, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { promisify } from 'util';
import { SecurityIssue } from '../types/index.js';
import { BaseScanner } from './base-scanner.js';

const execAsync = promisify(exec);

export class CheckovScanner extends BaseScanner {
    scannerType = 'checkov' as const;

    async scan(code: string): Promise<SecurityIssue[]> {
        const tmpDir = join(tmpdir(), `checkov-${Date.now()}`);
        const tmpFile = join(tmpDir, 'main.tf');

        try {
            await mkdir(tmpDir, { recursive: true });
            await writeFile(tmpFile, code);

            const { stdout } = await execAsync(
                `checkov -d ${tmpDir} -o json --compact`,
                { maxBuffer: 10 * 1024 * 1024 }
            );

            const result = JSON.parse(stdout);
            const issues: SecurityIssue[] = [];

            const failedChecks = result.results?.failed_checks || [];
            for (const item of failedChecks) {
                issues.push({
                    id: item.check_id || 'CKV_UNKNOWN',
                    severity: this.mapCheckovSeverity(item.severity || item.check_id),
                    resource: item.resource || 'unknown',
                    line: item.file_line_range?.[0],
                    title: item.check_name || 'Unknown',
                    description: item.guideline || item.check_name || '',
                    remediation: item.guideline,
                    scanner: 'checkov'
                });
            }

            return issues;
        } catch (error: any) {
            // Checkov returns non-zero exit on findings
            if (error.stdout) {
                try {
                    const result = JSON.parse(error.stdout);
                    const failedChecks = result.results?.failed_checks || [];
                    return failedChecks.map((item: any) => ({
                        id: item.check_id || 'CKV_UNKNOWN',
                        severity: this.mapCheckovSeverity(item.severity || item.check_id),
                        resource: item.resource || 'unknown',
                        line: item.file_line_range?.[0],
                        title: item.check_name || 'Unknown',
                        description: item.guideline || item.check_name || '',
                        remediation: item.guideline,
                        scanner: 'checkov'
                    }));
                } catch { }
            }
            console.error(`checkov scan error: ${error.message}`);
            return [];
        } finally {
            try { await unlink(tmpFile); } catch { }
        }
    }

    private mapCheckovSeverity(severity: string): 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' {
        const upper = severity?.toUpperCase() || '';
        if (upper.includes('CRITICAL') || upper.includes('CKV_AWS_1')) return 'CRITICAL';
        if (upper.includes('HIGH')) return 'HIGH';
        if (upper.includes('MEDIUM') || upper.includes('WARNING')) return 'MEDIUM';
        return 'MEDIUM'; // Default for Checkov
    }

    async isAvailable(): Promise<boolean> {
        try {
            await execAsync('checkov --version');
            return true;
        } catch {
            return false;
        }
    }

    async getVersion(): Promise<string> {
        try {
            const { stdout } = await execAsync('checkov --version');
            return stdout.trim();
        } catch {
            return 'unknown';
        }
    }
}
