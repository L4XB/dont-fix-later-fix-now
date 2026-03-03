/**
 * Base Scanner Interface
 * Abstract base for all IaC security scanners
 */

import { execSync } from 'child_process';
import { mkdirSync, unlinkSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { SecurityIssue, Severity } from '../types/evaluation.js';
import {
    IScannerParser,
    RawScannerOutput,
    ScannerExecutionOptions,
    ScannerResult,
    ScannerType
} from '../types/scanner.js';
import { Logger } from '../utils/logger.js';

export abstract class BaseScanner implements IScannerParser {
    abstract readonly scannerType: ScannerType;
    protected logger: Logger;
    protected timeout: number = 60000; // 60 seconds default
    protected retries: number = 1;

    constructor() {
        this.logger = new Logger('Scanner');
    }

    /**
     * Check if scanner is available on system
     */
    async isAvailable(): Promise<boolean> {
        try {
            execSync(`which ${this.scannerType}`, { stdio: 'pipe' });
            return true;
        } catch {
            return false;
        }
    }

    /**
     * Get scanner version
     */
    async getVersion(): Promise<string> {
        try {
            const output = execSync(`${this.scannerType} --version`, {
                encoding: 'utf-8',
                stdio: 'pipe'
            });
            return output.trim().split('\n')[0];
        } catch {
            return 'unknown';
        }
    }

    /**
     * Scan Terraform code
     */
    async scan(code: string, options?: ScannerExecutionOptions): Promise<ScannerResult> {
        const startTime = Date.now();

        try {
            // Create temporary file
            const tempFile = this.createTempFile(code);

            // Execute scanner
            const rawOutput = await this.execute(tempFile, options);

            // Clean up
            this.cleanup(tempFile);

            // Parse output
            const issues = this.parse(rawOutput.stdout);

            const executionTime = Date.now() - startTime;

            return {
                scanner: this.scannerType,
                timestamp: new Date().toISOString(),
                executionTimeMs: executionTime,
                issues,
                totalIssues: issues.length,
                bySeverity: this.countBySeverity(issues),
                success: true
            };
        } catch (error) {
            const executionTime = Date.now() - startTime;
            this.logger.error(`Scan failed`, error as Error);

            return {
                scanner: this.scannerType,
                timestamp: new Date().toISOString(),
                executionTimeMs: executionTime,
                issues: [],
                totalIssues: 0,
                bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
                success: false,
                error: error instanceof Error ? error.message : 'Unknown error'
            };
        }
    }

    /**
     * Execute scanner command
     */
    protected async execute(
        filePath: string,
        options?: ScannerExecutionOptions
    ): Promise<RawScannerOutput> {
        const startTime = Date.now();
        const timeout = options?.timeout || this.timeout;

        try {
            const command = this.buildCommand(filePath);
            this.logger.debug(`Executing: ${command}`);

            const stdout = execSync(command, {
                encoding: 'utf-8',
                timeout,
                stdio: 'pipe',
                env: { ...process.env, ...options?.env },
                cwd: options?.cwd
            });

            return {
                scanner: this.scannerType,
                exitCode: 0,
                stdout,
                stderr: '',
                executionTimeMs: Date.now() - startTime,
                success: true
            };
        } catch (error: any) {
            // Many scanners exit with non-zero when issues are found
            // We still want the output in that case
            const stdout = error.stdout || '';
            const stderr = error.stderr || '';

            return {
                scanner: this.scannerType,
                exitCode: error.status || 1,
                stdout,
                stderr,
                executionTimeMs: Date.now() - startTime,
                success: stdout.length > 0 // Success if we got output
            };
        }
    }

    /**
     * Build scanner command - to be implemented by each scanner
     */
    protected abstract buildCommand(filePath: string): string;

    /**
     * Parse scanner output - to be implemented by each scanner
     */
    abstract parse(output: string): SecurityIssue[];

    /**
     * Map scanner-specific severity - to be implemented by each scanner
     */
    abstract mapSeverity(scannerSeverity: string): Severity;

    /**
     * Validate output format
     */
    validate(output: string): boolean {
        try {
            JSON.parse(output);
            return true;
        } catch {
            return false;
        }
    }

    /**
     * Create temporary file for scanning
     */
    protected createTempFile(code: string): string {
        const tempDir = join(tmpdir(), 'iac-evaluation');
        mkdirSync(tempDir, { recursive: true });

        const tempFile = join(tempDir, `terraform-${Date.now()}.tf`);
        writeFileSync(tempFile, code);

        return tempFile;
    }

    /**
     * Clean up temporary files
     */
    protected cleanup(filePath: string): void {
        try {
            unlinkSync(filePath);
        } catch (error) {
            this.logger.warn(`Failed to clean up temp file: ${filePath}`);
        }
    }

    /**
     * Count issues by severity
     */
    protected countBySeverity(issues: SecurityIssue[]): Record<Severity, number> {
        return {
            CRITICAL: issues.filter(i => i.severity === 'CRITICAL').length,
            HIGH: issues.filter(i => i.severity === 'HIGH').length,
            MEDIUM: issues.filter(i => i.severity === 'MEDIUM').length,
            LOW: issues.filter(i => i.severity === 'LOW').length
        };
    }
}
