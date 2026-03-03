/**
 * tfsec Scanner Parser
 */

import { SecurityIssue, Severity } from '../../types/evaluation.js';
import { ScannerType } from '../../types/scanner.js';
import { BaseScanner } from '../base-scanner.js';

export class TfsecScanner extends BaseScanner {
    readonly scannerType: ScannerType = 'tfsec';

    protected buildCommand(filePath: string): string {
        return `tfsec ${filePath} --format json --no-color`;
    }

    parse(output: string): SecurityIssue[] {
        const issues: SecurityIssue[] = [];

        try {
            const data = JSON.parse(output);

            if (data.results) {
                for (const result of data.results) {
                    issues.push({
                        id: result.rule_id || result.long_id || 'TFSEC_UNKNOWN',
                        severity: this.mapSeverity(result.severity),
                        resource: result.resource || 'unknown',
                        title: result.rule_description || result.description || 'Unknown',
                        description: result.description || result.rule_description || '',
                        file: result.location?.filename,
                        line: result.location?.start_line,
                        scanner: 'tfsec'
                    });
                }
            }
        } catch (error) {
            this.logger.warn('Failed to parse tfsec output');
        }

        return issues;
    }

    mapSeverity(scannerSeverity: string): Severity {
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
}
