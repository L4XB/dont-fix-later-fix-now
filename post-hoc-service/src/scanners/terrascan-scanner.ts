/**
 * Terrascan Scanner
 */

import { exec } from 'child_process';
import { mkdir, unlink, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { promisify } from 'util';
import { SecurityIssue } from '../types/index.js';
import { BaseScanner } from './base-scanner.js';

const execAsync = promisify(exec);

export class TerrascanScanner extends BaseScanner {
    scannerType = 'terrascan' as const;

    async scan(code: string): Promise<SecurityIssue[]> {
        const tmpDir = join(tmpdir(), `terrascan-${Date.now()}`);
        const tmpFile = join(tmpDir, 'main.tf');

        try {
            await mkdir(tmpDir, { recursive: true });
            await writeFile(tmpFile, code);

            const { stdout } = await execAsync(
                `terrascan scan -d ${tmpDir} -o json`,
                { maxBuffer: 10 * 1024 * 1024 }
            );

            const result = JSON.parse(stdout);
            const issues: SecurityIssue[] = [];

            const violations = result.results?.violations || [];
            for (const item of violations) {
                issues.push({
                    id: item.rule_id || 'TERRASCAN_UNKNOWN',
                    severity: this.mapSeverity(item.severity),
                    resource: item.resource_name || 'unknown',
                    line: item.line,
                    title: item.rule_name || 'Unknown',
                    description: item.description || '',
                    remediation: item.remediation,
                    scanner: 'terrascan'
                });
            }

            return issues;
        } catch (error: any) {
            // Terrascan returns non-zero on findings
            if (error.stdout) {
                try {
                    const result = JSON.parse(error.stdout);
                    const issues: SecurityIssue[] = [];

                    const violations = result.results?.violations || [];
                    for (const item of violations) {
                        issues.push({
                            id: item.rule_id || 'TERRASCAN_UNKNOWN',
                            severity: this.mapSeverity(item.severity),
                            resource: item.resource_name || 'unknown',
                            line: item.line,
                            title: item.rule_name || 'Unknown',
                            description: item.description || '',
                            remediation: item.remediation,
                            scanner: 'terrascan'
                        });
                    }

                    return issues;
                } catch { }
            }
            console.error(`terrascan scan error: ${error.message}`);
            return [];
        } finally {
            try { await unlink(tmpFile); } catch { }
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
            return stdout.split('\n')[0].trim();
        } catch {
            return 'unknown';
        }
    }
}
