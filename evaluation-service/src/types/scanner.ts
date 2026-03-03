/**
 * Scanner Integration Types
 * Abstractions for different IaC security scanners
 */

import { SecurityIssue, Severity } from './evaluation.js';

/**
 * Supported scanners
 */
export type ScannerType = 'checkov' | 'tfsec' | 'trivy' | 'terrascan' | 'kics';

/**
 * Scanner availability status
 */
export interface ScannerStatus {
    scanner: ScannerType;
    available: boolean;
    version?: string;
    path?: string;
    error?: string;
}

/**
 * Scanner configuration
 */
export interface ScannerConfig {
    type: ScannerType;
    enabled: boolean;
    command: string;
    timeout: number; // milliseconds
    retries: number;
}

/**
 * Raw scanner output
 */
export interface RawScannerOutput {
    scanner: ScannerType;
    exitCode: number;
    stdout: string;
    stderr: string;
    executionTimeMs: number;
    success: boolean;
    error?: string;
}

/**
 * Parsed scanner results
 */
export interface ScannerResult {
    scanner: ScannerType;
    timestamp: string;
    executionTimeMs: number;

    issues: SecurityIssue[];
    totalIssues: number;
    bySeverity: Record<Severity, number>;

    success: boolean;
    error?: string;
}

/**
 * Scanner parser interface
 */
export interface IScannerParser {
    readonly scannerType: ScannerType;

    /**
     * Parse raw output into structured issues
     */
    parse(output: string): SecurityIssue[];

    /**
     * Map scanner-specific severity to standard severity
     */
    mapSeverity(scannerSeverity: string): Severity;

    /**
     * Validate that output is parseable
     */
    validate(output: string): boolean;
}

/**
 * Multi-scanner aggregated result
 */
export interface MultiScannerResult {
    timestamp: string;
    scannersRun: number;
    scannersSucceeded: number;
    scannersFailed: number;
    totalExecutionTimeMs: number;

    results: ScannerResult[];
    aggregatedIssues: SecurityIssue[];
}

/**
 * Scanner execution options
 */
export interface ScannerExecutionOptions {
    timeout?: number;
    retries?: number;
    env?: Record<string, string>;
    cwd?: string;
}
