/**
 * Checkov scanner integration
 */

import { exec } from 'child_process';
import { unlink, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { promisify } from 'util';
import { ScannerType, SecurityIssue, Severity } from '../types.js';
import { BaseScanner, ScanOptions } from './base-scanner.js';

const execAsync = promisify(exec);

export class CheckovScanner extends BaseScanner {
    scannerType: ScannerType = 'checkov';

    async scan(code: string, options?: ScanOptions): Promise<SecurityIssue[]> {
        const tmpFile = join(tmpdir(), `terraform-${Date.now()}.tf`);

        try {
            await writeFile(tmpFile, code);

            // Run checkov with JSON output
            const { stdout } = await execAsync(
                `checkov -f ${tmpFile} -o json --quiet`,
                { maxBuffer: 10 * 1024 * 1024 }
            );

            const result = JSON.parse(stdout);
            const issues: SecurityIssue[] = [];

            // Parse checkov results
            if (result.results?.failed_checks) {
                for (const check of result.results.failed_checks) {
                    const severity = this.mapSeverity(check.check_class);

                    if (options?.severityThreshold &&
                        !this.meetsSeverityThreshold(severity, options.severityThreshold)) {
                        continue;
                    }

                    issues.push({
                        id: check.check_id,
                        severity,
                        resource: check.resource || 'unknown',
                        line: check.file_line_range?.[0],
                        title: check.check_name,
                        description: check.description || check.check_name,
                        impact: 'Potential security misconfiguration',
                        remediation: {
                            description: check.guideline || 'Review checkov documentation',
                            automated_fix: false,
                        },
                        references: check.guideline ? [check.guideline] : [],
                        scanner: 'checkov',
                    });
                }
            }

            return issues;
        } catch (error: any) {
            // Checkov returns non-zero exit when issues are found
            if (error.stdout) {
                try {
                    const result = JSON.parse(error.stdout);
                    const issues: SecurityIssue[] = [];

                    if (result.results?.failed_checks) {
                        for (const check of result.results.failed_checks) {
                            const severity = this.mapSeverity(check.check_class);

                            if (options?.severityThreshold &&
                                !this.meetsSeverityThreshold(severity, options.severityThreshold)) {
                                continue;
                            }

                            issues.push({
                                id: check.check_id,
                                severity,
                                resource: check.resource || 'unknown',
                                line: check.file_line_range?.[0],
                                title: check.check_name,
                                description: check.description || check.check_name,
                                impact: 'Potential security misconfiguration',
                                remediation: {
                                    description: check.guideline || 'Review checkov documentation',
                                    automated_fix: false,
                                },
                                references: check.guideline ? [check.guideline] : [],
                                scanner: 'checkov',
                            });
                        }
                    }

                    return issues;
                } catch {
                    // Parsing failed
                }
            }

            console.error(`checkov scan error: ${error.message}`);
            return [];
        } finally {
            try {
                await unlink(tmpFile);
            } catch {
                // Ignore
            }
        }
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

    private mapSeverity(checkClass: string): Severity {
        // Checkov uses check classes, map to severity
        if (checkClass?.includes('CKV_AWS_')) return 'HIGH';
        return 'MEDIUM';
    }

    private meetsSeverityThreshold(severity: Severity, threshold: Severity): boolean {
        const levels: Severity[] = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
        return levels.indexOf(severity) >= levels.indexOf(threshold);
    }
}
