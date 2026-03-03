/**
 * Terrascan Scanner Parser
 */

import { SecurityIssue, Severity } from '../../types/evaluation.js';
import { ScannerType } from '../../types/scanner.js';
import { BaseScanner } from '../base-scanner.js';

export class TerrascanScanner extends BaseScanner {
    readonly scannerType: ScannerType = 'terrascan';

    protected buildCommand(filePath: string): string {
        return `terrascan scan -f ${filePath} -o json`;
    }

    parse(output: string): SecurityIssue[] {
        const issues: SecurityIssue[] = [];

        try {
            const data = JSON.parse(output);

            if (data.results && data.results.violations) {
                for (const violation of data.results.violations) {
                    issues.push({
                        id: violation.rule_id || 'TERRASCAN_UNKNOWN',
                        severity: this.mapSeverity(violation.severity),
                        resource: violation.resource_name || 'unknown',
                        title: violation.rule_name || 'Unknown',
                        description: violation.description || '',
                        file: violation.file,
                        line: violation.line,
                        scanner: 'terrascan'
                    });
                }
            }
        } catch (error) {
            this.logger.warn('Failed to parse Terrascan output');
        }

        return issues;
    }

    mapSeverity(scannerSeverity: string): Severity {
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
}
