/**
 * Trivy Scanner
 */

import { exec } from 'child_process';
import { unlink, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { promisify } from 'util';
import { ScannerType, SecurityIssue, Severity } from '../types.js';
import { BaseScanner, ScanOptions } from './base-scanner.js';

const execAsync = promisify(exec);

export class TrivyScanner extends BaseScanner {
    scannerType: ScannerType = 'trivy';

    async scan(code: string, options?: ScanOptions): Promise<SecurityIssue[]> {
        const tmpFile = join(tmpdir(), `terraform-${Date.now()}.tf`);

        try {
            await writeFile(tmpFile, code);

            const { stdout } = await execAsync(
                `trivy config ${tmpFile} --format json --quiet`,
                { maxBuffer: 10 * 1024 * 1024 }
            );

            const result = JSON.parse(stdout);
            const issues: SecurityIssue[] = [];

            if (result.Results) {
                for (const res of result.Results) {
                    if (res.Misconfigurations) {
                        for (const misc of res.Misconfigurations) {
                            const severity = this.mapSeverity(misc.Severity);

                            if (options?.severityThreshold &&
                                !this.meetsSeverityThreshold(severity, options.severityThreshold)) {
                                continue;
                            }

                            issues.push({
                                id: misc.ID || 'TRIVY_UNKNOWN',
                                severity,
                                resource: res.Target || 'unknown',
                                line: misc.CauseMetadata?.StartLine,
                                title: misc.Title || 'Unknown',
                                description: misc.Description || misc.Message || '',
                                impact: misc.Message || 'Security misconfiguration',
                                remediation: {
                                    description: misc.Resolution || 'Review Trivy documentation',
                                    automated_fix: false
                                },
                                references: misc.References || [],
                                scanner: 'trivy'
                            });
                        }
                    }
                }
            }

            return issues;
        } catch (error: any) {
            // Trivy may return non-zero on findings, try to parse stdout
            if (error.stdout) {
                try {
                    const result = JSON.parse(error.stdout);
                    const issues: SecurityIssue[] = [];

                    if (result.Results) {
                        for (const res of result.Results) {
                            if (res.Misconfigurations) {
                                for (const misc of res.Misconfigurations) {
                                    const severity = this.mapSeverity(misc.Severity);

                                    if (options?.severityThreshold &&
                                        !this.meetsSeverityThreshold(severity, options.severityThreshold)) {
                                        continue;
                                    }

                                    issues.push({
                                        id: misc.ID || 'TRIVY_UNKNOWN',
                                        severity,
                                        resource: res.Target || 'unknown',
                                        line: misc.CauseMetadata?.StartLine,
                                        title: misc.Title || 'Unknown',
                                        description: misc.Description || misc.Message || '',
                                        impact: misc.Message || 'Security misconfiguration',
                                        remediation: {
                                            description: misc.Resolution || 'Review Trivy documentation',
                                            automated_fix: false
                                        },
                                        references: misc.References || [],
                                        scanner: 'trivy'
                                    });
                                }
                            }
                        }
                    }

                    return issues;
                } catch {
                    // Parsing failed
                }
            }
            console.error(`trivy scan error: ${error.message}`);
            return [];
        } finally {
            try {
                await unlink(tmpFile);
            } catch { }
        }
    }

    async isAvailable(): Promise<boolean> {
        try {
            await execAsync('trivy --version');
            return true;
        } catch {
            return false;
        }
    }

    async getVersion(): Promise<string> {
        try {
            const { stdout } = await execAsync('trivy --version');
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
