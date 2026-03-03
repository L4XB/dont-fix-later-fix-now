/**
 * Trivy Scanner
 */

import { exec } from 'child_process';
import { mkdir, unlink, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { promisify } from 'util';
import { SecurityIssue } from '../types/index.js';
import { BaseScanner } from './base-scanner.js';

const execAsync = promisify(exec);

export class TrivyScanner extends BaseScanner {
    scannerType = 'trivy' as const;

    async scan(code: string): Promise<SecurityIssue[]> {
        const tmpDir = join(tmpdir(), `trivy-${Date.now()}`);
        const tmpFile = join(tmpDir, 'main.tf');

        try {
            await mkdir(tmpDir, { recursive: true });
            await writeFile(tmpFile, code);

            const { stdout } = await execAsync(
                `trivy config ${tmpDir} --format json`,
                { maxBuffer: 10 * 1024 * 1024 }
            );

            const result = JSON.parse(stdout);
            const issues: SecurityIssue[] = [];

            const results = result.Results || [];
            for (const fileResult of results) {
                const misconfigs = fileResult.Misconfigurations || [];
                for (const item of misconfigs) {
                    issues.push({
                        id: item.ID || item.AVDID || 'TRIVY_UNKNOWN',
                        severity: this.mapSeverity(item.Severity),
                        resource: item.CauseMetadata?.Resource || 'unknown',
                        line: item.CauseMetadata?.StartLine,
                        title: item.Title || 'Unknown',
                        description: item.Description || item.Message || '',
                        remediation: item.Resolution,
                        scanner: 'trivy'
                    });
                }
            }

            return issues;
        } catch (error: any) {
            console.error(`trivy scan error: ${error.message}`);
            return [];
        } finally {
            try { await unlink(tmpFile); } catch { }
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
            return stdout.split('\n')[0].trim();
        } catch {
            return 'unknown';
        }
    }
}
