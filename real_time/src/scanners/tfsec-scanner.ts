/**
 * tfsec Scanner
 */

import { exec } from 'child_process';
import { unlink, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { promisify } from 'util';
import { ScannerType, SecurityIssue, Severity } from '../types.js';
import { BaseScanner, ScanOptions } from './base-scanner.js';

const execAsync = promisify(exec);

export class TfsecScanner extends BaseScanner {
    scannerType: ScannerType = 'tfsec';

    async scan(code: string, options?: ScanOptions): Promise<SecurityIssue[]> {
        const tmpFile = join(tmpdir(), `terraform-${Date.now()}.tf`);

        try {
            await writeFile(tmpFile, code);

            const { stdout } = await execAsync(
                `tfsec ${tmpFile} --format json --no-color`,
                { maxBuffer: 10 * 1024 * 1024 }
            );

            const result = JSON.parse(stdout);
            const issues: SecurityIssue[] = [];

            if (result.results) {
                for (const item of result.results) {
                    const severity = this.mapSeverity(item.severity);

                    if (options?.severityThreshold &&
                        !this.meetsSeverityThreshold(severity, options.severityThreshold)) {
                        continue;
                    }

                    issues.push({
                        id: item.rule_id || item.long_id || 'TFSEC_UNKNOWN',
                        severity,
                        resource: item.resource || 'unknown',
                        line: item.location?.start_line,
                        title: item.rule_description || item.description || 'Unknown',
                        description: item.description || item.rule_description || '',
                        impact: item.impact || 'Security misconfiguration',
                        remediation: {
                            description: item.resolution || 'Review tfsec documentation',
                            automated_fix: false
                        },
                        references: item.links || [],
                        scanner: 'tfsec'
                    });
                }
            }

            return issues;
        } catch (error: any) {
            // tfsec may return non-zero on findings, try to parse stdout
            if (error.stdout) {
                try {
                    const result = JSON.parse(error.stdout);
                    const issues: SecurityIssue[] = [];

                    if (result.results) {
                        for (const item of result.results) {
                            const severity = this.mapSeverity(item.severity);

                            if (options?.severityThreshold &&
                                !this.meetsSeverityThreshold(severity, options.severityThreshold)) {
                                continue;
                            }

                            issues.push({
                                id: item.rule_id || item.long_id || 'TFSEC_UNKNOWN',
                                severity,
                                resource: item.resource || 'unknown',
                                line: item.location?.start_line,
                                title: item.rule_description || item.description || 'Unknown',
                                description: item.description || item.rule_description || '',
                                impact: item.impact || 'Security misconfiguration',
                                remediation: {
                                    description: item.resolution || 'Review tfsec documentation',
                                    automated_fix: false
                                },
                                references: item.links || [],
                                scanner: 'tfsec'
                            });
                        }
                    }

                    return issues;
                } catch {
                    // Parsing failed
                }
            }

            console.error(`tfsec scan error: ${error.message}`);
            return [];
        } finally {
            try {
                await unlink(tmpFile);
            } catch { }
        }
    }

    async isAvailable(): Promise<boolean> {
        try {
            await execAsync('tfsec --version');
            return true;
        } catch {
            return false;
        }
    }

    async getVersion(): Promise<string> {
        try {
            const { stdout } = await execAsync('tfsec --version');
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

    private meetsSeverityThreshold(severity: Severity, threshold: Severity): boolean {
        const levels: Severity[] = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
        return levels.indexOf(severity) >= levels.indexOf(threshold);
    }
}
