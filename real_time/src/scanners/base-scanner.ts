/**
 * Base scanner interface
 */

import { ScannerType, SecurityIssue } from '../types.js';

export abstract class BaseScanner {
    abstract scannerType: ScannerType;

    /**
     * Scan Terraform code for security issues
     */
    abstract scan(code: string, options?: ScanOptions): Promise<SecurityIssue[]>;

    /**
     * Check if scanner is available on the system
     */
    abstract isAvailable(): Promise<boolean>;

    /**
     * Get scanner version
     */
    abstract getVersion(): Promise<string>;
}

export interface ScanOptions {
    severityThreshold?: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
    resourceType?: string;
    customRules?: string[];
}
