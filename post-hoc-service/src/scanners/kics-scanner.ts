/**
 * KICS Scanner
 */

import { exec } from 'child_process';
import { mkdir, readFile, unlink, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { promisify } from 'util';
import { SecurityIssue } from '../types/index.js';
import { BaseScanner } from './base-scanner.js';

const execAsync = promisify(exec);

export class KICSScanner extends BaseScanner {
    scannerType = 'kics' as const;

    async scan(code: string): Promise<SecurityIssue[]> {
        const tmpDir = join(tmpdir(), `kics-${Date.now()}`);
        const tmpFile = join(tmpDir, 'main.tf');
        const outputFile = join(tmpDir, 'results.json');

        try {
            await mkdir(tmpDir, { recursive: true });
            await writeFile(tmpFile, code);

            await execAsync(
                `kics scan -p ${tmpDir} -o ${tmpDir} --report-formats json --no-progress`,
                { maxBuffer: 10 * 1024 * 1024 }
            );

            // KICS writes to results.json in output dir
            const output = await readFile(outputFile, 'utf-8');
            const result = JSON.parse(output);
            const issues: SecurityIssue[] = [];

            const queries = result.queries || [];
            for (const query of queries) {
                const files = query.files || [];
                for (const file of files) {
                    issues.push({
                        id: query.query_id || 'KICS_UNKNOWN',
                        severity: this.mapSeverity(query.severity),
                        resource: file.resource_name || file.file_name || 'unknown',
                        line: file.line,
                        title: query.query_name || 'Unknown',
                        description: query.description || '',
                        remediation: query.remediation,
                        scanner: 'kics'
                    });
                }
            }

            return issues;
        } catch (error: any) {
            // KICS returns non-zero on findings
            try {
                const output = await readFile(outputFile, 'utf-8');
                const result = JSON.parse(output);
                const issues: SecurityIssue[] = [];

                const queries = result.queries || [];
                for (const query of queries) {
                    const files = query.files || [];
                    for (const file of files) {
                        issues.push({
                            id: query.query_id || 'KICS_UNKNOWN',
                            severity: this.mapSeverity(query.severity),
                            resource: file.resource_name || file.file_name || 'unknown',
                            line: file.line,
                            title: query.query_name || 'Unknown',
                            description: query.description || '',
                            remediation: query.remediation,
                            scanner: 'kics'
                        });
                    }
                }

                return issues;
            } catch { }
            console.error(`kics scan error: ${error.message}`);
            return [];
        } finally {
            try { await unlink(tmpFile); } catch { }
            try { await unlink(outputFile); } catch { }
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
            return stdout.split('\n')[0].trim();
        } catch {
            return 'unknown';
        }
    }
}
