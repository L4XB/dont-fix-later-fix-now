/**
 * KICS Scanner
 */

import { exec } from 'child_process';
import { unlink, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { dirname, join } from 'path';
import { promisify } from 'util';
import { ScannerType, SecurityIssue, Severity } from '../types.js';
import { BaseScanner, ScanOptions } from './base-scanner.js';

const execAsync = promisify(exec);

export class KICSScanner extends BaseScanner {
    scannerType: ScannerType = 'kics';

    async scan(code: string, options?: ScanOptions): Promise<SecurityIssue[]> {
        const tmpFile = join(tmpdir(), `terraform-${Date.now()}.tf`);

        try {
            await writeFile(tmpFile, code);

            const outputDir = dirname(tmpFile);
            const { stdout } = await execAsync(
                `kics scan -p ${tmpFile} -o ${outputDir} --report-formats json --no-progress`,
                { maxBuffer: 10 * 1024 * 1024 }
            );

            const result = JSON.parse(stdout);
            const issues: SecurityIssue[] = [];

            if (result.queries) {
                for (const query of result.queries) {
                    const severity = this.mapSeverity(query.severity);

                    if (options?.severityThreshold &&
                        !this.meetsSeverityThreshold(severity, options.severityThreshold)) {
                        continue;
                    }

                    issues.push({
                        id: query.query_id || 'KICS_UNKNOWN',
                        severity,
                        resource: query.file_name || 'unknown',
                        line: query.line,
                        title: query.query_name || 'Unknown',
                        description: query.description || '',
                        impact: 'Security misconfiguration',
                        remediation: {
                            description: query.description_url || 'Review KICS documentation',
                            automated_fix: false
                        },
                        references: query.description_url ? [query.description_url] : [],
                        scanner: 'kics'
                    });
                }
            }

            return issues;
        } catch (error: any) {
            if (error.stdout) {
                try {
                    const result = JSON.parse(error.stdout);
                    if (result.queries) {
                        return [];
                    }
                } catch { }
            }

            console.error(`kics scan error: ${error.message}`);
            return [];
        } finally {
            try {
                await unlink(tmpFile);
            } catch { }
        }
    }

    async isAvailable(): Promise<boolean> {
        try {
            await execAsync('kics version');
            return true;
        } catch {
            return false;
        }
    }

    async getVersion(): Promise<string> {
        try {
            const { stdout } = await execAsync('kics version');
            return stdout.trim();
        } catch {
            return 'unknown';
        }
    }

    private mapSeverity(scannerSeverity: string): Severity {
        const severity = scannerSeverity?.toUpperCase();

        switch (severity) {
            case 'CRITICAL':
                return 'CRITICAL';
            case 'HIGH':
                return 'HIGH';
            case 'MEDIUM':
                return 'MEDIUM';
            case 'LOW':
            case 'INFO':
                return 'LOW';
            default:
                return 'MEDIUM';
        }
    }

    private meetsSeverityThreshold(severity: Severity, threshold: Severity): boolean {
        const levels: Severity[] = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
        return levels.indexOf(severity) >= levels.indexOf(threshold);
    }
}
