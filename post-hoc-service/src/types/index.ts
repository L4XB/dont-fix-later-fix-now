/**
 * Post-Hoc Service Types
 * Scanner + Report Generator for manual LLM fixing workflow
 */

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type ScannerType = 'tfsec' | 'checkov' | 'trivy' | 'terrascan' | 'kics';

/**
 * Security issue found by scanners
 */
export interface SecurityIssue {
    id: string;
    severity: Severity;
    resource: string;
    title: string;
    description: string;
    remediation?: string;
    line?: number;
    scanner: string;
}

/**
 * Scan result from all scanners
 */
export interface ScanResult {
    timestamp: string;
    scanTimeMs: number;
    scannersUsed: ScannerType[];

    issues: SecurityIssue[];
    summary: {
        total: number;
        critical: number;
        high: number;
        medium: number;
        low: number;
    };
}

/**
 * LLM-friendly report for manual copy-paste
 */
export interface LLMReport {
    timestamp: string;
    format: 'markdown' | 'json' | 'plain';
    content: string;
    issueCount: number;
}
