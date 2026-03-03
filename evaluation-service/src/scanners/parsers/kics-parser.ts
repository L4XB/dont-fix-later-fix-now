/**
 * KICS Scanner Parser
 */

import { dirname } from 'path';
import { SecurityIssue, Severity } from '../../types/evaluation.js';
import { ScannerType } from '../../types/scanner.js';
import { BaseScanner } from '../base-scanner.js';

export class KICSScanner extends BaseScanner {
    readonly scannerType: ScannerType = 'kics';

    protected buildCommand(filePath: string): string {
        // KICS outputs to current directory, so we specify output path
        const outputDir = dirname(filePath);
        return `kics scan -p ${filePath} -o ${outputDir} --report-formats json --no-progress`;
    }

    parse(output: string): SecurityIssue[] {
        const issues: SecurityIssue[] = [];

        try {
            const data = JSON.parse(output);

            if (data.queries) {
                for (const query of data.queries) {
                    issues.push({
                        id: query.query_id || 'KICS_UNKNOWN',
                        severity: this.mapSeverity(query.severity),
                        resource: query.file_name || 'unknown',
                        title: query.query_name || 'Unknown',
                        description: query.description || '',
                        file: query.file_name,
                        line: query.line,
                        scanner: 'kics'
                    });
                }
            }
        } catch (error) {
            this.logger.warn('Failed to parse KICS output');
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
            case 'INFO':
                return 'LOW';
            default:
                return 'MEDIUM';
        }
    }
}
