/**
 * Scanner Manager
 * Coordinates all security scanners and builds ground truth
 */

import { MultiScannerResult, ScannerResult, ScannerStatus, ScannerType } from '../types/scanner.js';
import { Logger } from '../utils/logger.js';
import { BaseScanner } from './base-scanner.js';
import { CheckovScanner } from './parsers/checkov-parser.js';
import { KICSScanner } from './parsers/kics-parser.js';
import { TerrascanScanner } from './parsers/terrascan-parser.js';
import { TfsecScanner } from './parsers/tfsec-parser.js';
import { TrivyScanner } from './parsers/trivy-parser.js';

export class ScannerManager {
    private scanners: Map<ScannerType, BaseScanner>;
    private logger: Logger;

    constructor() {
        this.logger = new Logger('ScannerManager');
        this.scanners = new Map();

        // Initialize all scanners
        this.scanners.set('checkov', new CheckovScanner());
        this.scanners.set('tfsec', new TfsecScanner());
        this.scanners.set('trivy', new TrivyScanner());
        this.scanners.set('terrascan', new TerrascanScanner());
        this.scanners.set('kics', new KICSScanner());
    }

    /**
     * Check which scanners are available
     */
    async checkAvailableScanners(): Promise<ScannerStatus[]> {
        const status: ScannerStatus[] = [];

        for (const [type, scanner] of this.scanners) {
            const available = await scanner.isAvailable();
            const version = available ? await scanner.getVersion() : undefined;

            status.push({
                scanner: type,
                available,
                version,
                error: available ? undefined : `${type} not found in PATH`
            });

            if (available) {
                this.logger.success(`${type} available (${version})`);
            } else {
                this.logger.warn(`${type} not available`);
            }
        }

        return status;
    }

    /**
     * Run all available scanners on Terraform code
     */
    async runAllScanners(code: string): Promise<MultiScannerResult> {
        this.logger.section('Running All Scanners');
        const startTime = Date.now();

        const results: ScannerResult[] = [];
        let scannersRun = 0;
        let scannersSucceeded = 0;
        let scannersFailed = 0;

        // Run all scanners in parallel
        const scanPromises = Array.from(this.scanners.entries()).map(async ([type, scanner]) => {
            const available = await scanner.isAvailable();

            if (!available) {
                this.logger.warn(`Skipping ${type} (not available)`);
                return null;
            }

            scannersRun++;
            this.logger.info(`Running ${type}...`);

            try {
                const result = await scanner.scan(code);

                if (result.success) {
                    scannersSucceeded++;
                    this.logger.success(`${type} found ${result.totalIssues} issues`);
                } else {
                    scannersFailed++;
                    this.logger.error(`${type} failed`, new Error(result.error));
                }

                return result;
            } catch (error) {
                scannersFailed++;
                this.logger.error(`${type} error`, error as Error);
                return null;
            }
        });

        const scanResults = await Promise.all(scanPromises);

        // Filter out nulls
        results.push(...scanResults.filter(r => r !== null) as ScannerResult[]);

        const totalTime = Date.now() - startTime;

        // Aggregate all issues
        const aggregatedIssues = results.flatMap(r => r.issues);

        this.logger.section('Scan Complete');
        this.logger.info(`Scanners run: ${scannersRun}`);
        this.logger.info(`Succeeded: ${scannersSucceeded}`);
        this.logger.info(`Failed: ${scannersFailed}`);
        this.logger.info(`Total issues found: ${aggregatedIssues.length}`);
        this.logger.info(`Total time: ${totalTime}ms`);

        return {
            timestamp: new Date().toISOString(),
            scannersRun,
            scannersSucceeded,
            scannersFailed,
            totalExecutionTimeMs: totalTime,
            results,
            aggregatedIssues
        };
    }

    /**
     * Run specific scanners
     */
    async runScanners(code: string, scannerTypes: ScannerType[]): Promise<MultiScannerResult> {
        this.logger.section(`Running Selected Scanners: ${scannerTypes.join(', ')}`);
        const startTime = Date.now();

        const results: ScannerResult[] = [];
        let scannersRun = 0;
        let scannersSucceeded = 0;
        let scannersFailed = 0;

        for (const type of scannerTypes) {
            const scanner = this.scanners.get(type);

            if (!scanner) {
                this.logger.warn(`Unknown scanner: ${type}`);
                continue;
            }

            const available = await scanner.isAvailable();

            if (!available) {
                this.logger.warn(`${type} not available`);
                continue;
            }

            scannersRun++;
            this.logger.info(`Running ${type}...`);

            try {
                const result = await scanner.scan(code);
                results.push(result);

                if (result.success) {
                    scannersSucceeded++;
                    this.logger.success(`${type} found ${result.totalIssues} issues`);
                } else {
                    scannersFailed++;
                    this.logger.error(`${type} failed`, new Error(result.error));
                }
            } catch (error) {
                scannersFailed++;
                this.logger.error(`${type} error`, error as Error);
            }
        }

        const totalTime = Date.now() - startTime;
        const aggregatedIssues = results.flatMap(r => r.issues);

        return {
            timestamp: new Date().toISOString(),
            scannersRun,
            scannersSucceeded,
            scannersFailed,
            totalExecutionTimeMs: totalTime,
            results,
            aggregatedIssues
        };
    }

    /**
     * Get all scanner types
     */
    getScannerTypes(): ScannerType[] {
        return Array.from(this.scanners.keys());
    }
}
