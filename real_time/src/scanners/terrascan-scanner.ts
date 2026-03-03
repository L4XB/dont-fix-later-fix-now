/**
 * Terrascan Scanner
 */

import { exec } from 'child_process';
import { unlink, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { promisify } from 'util';
import { ScannerType, SecurityIssue, Severity } from '../types.js';
import { BaseScanner, ScanOptions } from './base-scanner.js';

const execAsync = promisify(exec);

export class TerrascanScanner extends BaseScanner {
    scannerType: ScannerType = 'terrascan';

    async scan(code: string, options?: ScanOptions): Promise<SecurityIssue[]> {
        const tmpFile = join(tmpdir(), `terraform-${Date.now()}.tf`);

        try {
            await writeFile(tmpFile, code);

            const { stdout } = await execAsync(
                `terrascan scan -f ${tmpFile} -o json`,
                { maxBuffer: 10 * 1024 * 1024 }
            );

            const result = JSON.parse(stdout);
            const issues: SecurityIssue[] = [];

            if (result.results && result.results.violations) {
                for (const violation of result.results.violations) {
                    const severity = this.mapSeverity(violation.severity);

                    if (options?.severityThreshold &&
                        !this.meetsSeverityThreshold(severity, options.severityThreshold)) {
                        continue;
                    }

                    issues.push({
                        id: violation.rule_id || 'TERRASCAN_UNKNOWN',
                        severity,
                        resource: violation.resource_name || 'unknown',
                        line: violation.line,
                        title: violation.rule_name || 'Unknown',
                        description: violation.description || '',
                        impact: 'Security misconfiguration',
                        remediation: {
                            description: 'Review Terrascan documentation',
                            automated_fix: false
                        },
                        references: [],
                        scanner: 'terrascan'
                    });
                }
            }

            return issues;
        } catch (error: any) {
            console.error(`terrascan scan error: ${error.message}`);
            return [];
        } finally {
            try {
                await unlink(tmpFile);
            } catch { }
        }
    }

    async isAvailable(): Promise<boolean> {
        try {
            await execAsync('terrascan version');
            return true;
        } catch {
            return false;
        }
    }

    async getVersion(): Promise<string> {
        try {
            const { stdout } = await execAsync('terrascan version');
            return stdout.trim();
        } catch {
            return 'unknown';
        }
    }

    private mapSeverity(scannerSeverity: string): Severity {
        const severity = scannerSeverity?.toUpperCase();

        switch (severity) {
            case 'HIGH':
                return 'HIGH';
            case 'MEDIUM':
                return 'MEDIUM';
            case 'LOW':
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
