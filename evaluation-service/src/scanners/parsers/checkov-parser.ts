/**
 * Checkov Scanner Parser
 */

import { SecurityIssue, Severity } from '../../types/evaluation.js';
import { ScannerType } from '../../types/scanner.js';
import { BaseScanner } from '../base-scanner.js';

export class CheckovScanner extends BaseScanner {
    readonly scannerType: ScannerType = 'checkov';

    protected buildCommand(filePath: string): string {
        return `checkov -f ${filePath} --output json --quiet`;
    }

    parse(output: string): SecurityIssue[] {
        const issues: SecurityIssue[] = [];

        try {
            const data = JSON.parse(output);

            if (data.results && data.results.failed_checks) {
                for (const check of data.results.failed_checks) {
                    issues.push({
                        id: check.check_id || 'CKV_UNKNOWN',
                        severity: this.mapSeverity(check.severity),
                        resource: check.resource || 'unknown',
                        title: check.check_name || 'Unknown check',
                        description: check.description || check.check_name || '',
                        file: check.file_path,
                        line: check.file_line_range?.[0],
                        scanner: 'checkov'
                    });
                }
            }
        } catch (error) {
            this.logger.warn('Failed to parse Checkov output');
        }

        return issues;
    }

    mapSeverity(scannerSeverity: string): Severity {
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
}
