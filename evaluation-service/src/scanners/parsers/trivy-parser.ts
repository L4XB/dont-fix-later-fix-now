/**
 * Trivy Scanner Parser
 */

import { SecurityIssue, Severity } from '../../types/evaluation.js';
import { ScannerType } from '../../types/scanner.js';
import { BaseScanner } from '../base-scanner.js';

export class TrivyScanner extends BaseScanner {
    readonly scannerType: ScannerType = 'trivy';

    protected buildCommand(filePath: string): string {
        return `trivy config ${filePath} --format json --quiet`;
    }

    parse(output: string): SecurityIssue[] {
        const issues: SecurityIssue[] = [];

        try {
            const data = JSON.parse(output);

            if (data.Results) {
                for (const result of data.Results) {
                    if (result.Misconfigurations) {
                        for (const misc of result.Misconfigurations) {
                            issues.push({
                                id: misc.ID || 'TRIVY_UNKNOWN',
                                severity: this.mapSeverity(misc.Severity),
                                resource: result.Target || 'unknown',
                                title: misc.Title || 'Unknown',
                                description: misc.Description || misc.Message || '',
                                file: result.Target,
                                scanner: 'trivy'
                            });
                        }
                    }
                }
            }
        } catch (error) {
            this.logger.warn('Failed to parse Trivy output');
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
