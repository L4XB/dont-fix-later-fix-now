/**
 * Scanner Manager - Orchestrates multiple scanners
 */

import { TerraformParser } from '../parser/terraform-parser.js';
import { MultiRunScanResult, ScanMetrics, ScannerType, ScanResult, SecurityIssue, Severity } from '../types.js';
import { AvailabilityScanner } from './availability-scanner.js';
import { AzureSecurityScanner } from './azure-scanner.js';
import { BaseScanner } from './base-scanner.js';
import { CheckovScanner } from './checkov-scanner.js';
import { GCPSecurityScanner } from './gcp-scanner.js';
import { IAMScanner } from './iam-scanner.js';
import { KICSScanner } from './kics-scanner.js';
import { SecretsScanner } from './secrets-scanner.js';
import { SecurityGroupScanner } from './security-group-scanner.js';
import { TerraformBestPracticesScanner } from './terraform-best-practices-scanner.js';
import { TerrascanScanner } from './terrascan-scanner.js';
import { TfsecScanner } from './tfsec-scanner.js';
import { TrivyScanner } from './trivy-scanner.js';

export class ScannerManager {
    private scanners: Map<ScannerType, BaseScanner>;
    private secretsScanner: SecretsScanner;
    private iamScanner: IAMScanner;
    private securityGroupScanner: SecurityGroupScanner;
    private availabilityScanner: AvailabilityScanner;
    private bestPracticesScanner: TerraformBestPracticesScanner;
    private azureScanner: AzureSecurityScanner;
    private gcpScanner: GCPSecurityScanner;
    private parser: TerraformParser;

    constructor() {
        this.scanners = new Map();
        this.scanners.set('tfsec', new TfsecScanner());
        this.scanners.set('checkov', new CheckovScanner());
        this.scanners.set('trivy', new TrivyScanner());
        this.scanners.set('terrascan', new TerrascanScanner());
        this.scanners.set('kics', new KICSScanner());
        this.secretsScanner = new SecretsScanner();
        this.iamScanner = new IAMScanner();
        this.securityGroupScanner = new SecurityGroupScanner();
        this.availabilityScanner = new AvailabilityScanner();
        this.bestPracticesScanner = new TerraformBestPracticesScanner();
        this.azureScanner = new AzureSecurityScanner();
        this.gcpScanner = new GCPSecurityScanner();
        this.parser = new TerraformParser();
    }

    /**
     * Scan with all available scanners
     */
    async scanAll(code: string, options?: {
        severityFilter?: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
        scanners?: ScannerType[];
    }): Promise<ScanResult> {
        const startTime = Date.now();
        const allIssues: SecurityIssue[] = [];
        const scannersUsed: ScannerType[] = [];
        const issuesByScanner: Record<string, number> = {};

        // Parse resources first for metrics
        const parseStartTime = Date.now();
        const resources = await this.parser.parseResourcesAdvanced(code);
        const parseTime = Date.now() - parseStartTime;

        // Determine which scanners to use
        const scannersToUse = options?.scanners || Array.from(this.scanners.keys());

        // Run scanners in parallel
        const scannerStartTime = Date.now();
        const scanPromises = scannersToUse.map(async (type) => {
            const scanner = this.scanners.get(type);
            if (!scanner) return [];

            const isAvailable = await scanner.isAvailable();
            if (!isAvailable) {
                console.warn(`Scanner ${type} is not available, skipping`);
                return [];
            }

            scannersUsed.push(type);
            return scanner.scan(code, { severityThreshold: options?.severityFilter });
        });

        const results = await Promise.all(scanPromises);

        // Run all built-in scanners in parallel for better performance
        const builtInScanners = [
            this.secretsScanner.scan(code).catch((error: any) => {
                console.warn('Secrets scanner failed:', error);
                return [];
            }),
            this.iamScanner.scan(code).catch((error: any) => {
                console.warn('IAM scanner failed:', error);
                return [];
            }),
            this.securityGroupScanner.scan(code).catch((error: any) => {
                console.warn('Security group scanner failed:', error);
                return [];
            }),
            this.availabilityScanner.scan(code).catch((error: any) => {
                console.warn('Availability scanner failed:', error);
                return [];
            }),
            this.bestPracticesScanner.scan(code).catch((error: any) => {
                console.warn('Best practices scanner failed:', error);
                return [];
            }),
            this.azureScanner.scan(code).catch((error: any) => {
                console.warn('Azure scanner failed:', error);
                return [];
            }),
            this.gcpScanner.scan(code).catch((error: any) => {
                console.warn('GCP scanner failed:', error);
                return [];
            })
        ];

        const builtInResults = await Promise.all(builtInScanners);
        results.push(...builtInResults);

        // Merge and deduplicate issues
        let duplicatesFiltered = 0;
        for (const issues of results) {
            for (const issue of issues) {
                // Track issues by scanner
                const scannerName = issue.scanner || 'unknown';
                issuesByScanner[scannerName] = (issuesByScanner[scannerName] || 0) + 1;

                // Simple deduplication by ID and resource
                const exists = allIssues.some(
                    (existing) => existing.id === issue.id && existing.resource === issue.resource
                );
                if (!exists) {
                    allIssues.push(issue);
                } else {
                    duplicatesFiltered++;
                }
            }
        }

        const scannerTime = Date.now() - scannerStartTime;

        // Calculate summary
        const summary = {
            total_issues: allIssues.length,
            critical: allIssues.filter((i) => i.severity === 'CRITICAL').length,
            high: allIssues.filter((i) => i.severity === 'HIGH').length,
            medium: allIssues.filter((i) => i.severity === 'MEDIUM').length,
            low: allIssues.filter((i) => i.severity === 'LOW').length,
        };

        // Build metrics
        const issuesBySeverity: Record<Severity, number> = {
            'CRITICAL': summary.critical,
            'HIGH': summary.high,
            'MEDIUM': summary.medium,
            'LOW': summary.low
        };

        const metrics: ScanMetrics = {
            total_scan_time_ms: Date.now() - startTime,
            parse_time_ms: parseTime,
            scanner_time_ms: scannerTime,
            parser_used: this.parser.lastParserUsed,
            resources_parsed: resources.length,
            scanners_executed: scannersUsed.length + 7, // + built-in scanners
            issues_by_scanner: issuesByScanner,
            issues_by_severity: issuesBySeverity,
            false_positives_filtered: duplicatesFiltered,
            timestamp: new Date().toISOString()
        };

        return {
            status: allIssues.length > 0 ? 'issues_found' : 'clean',
            summary,
            issues: allIssues,
            scan_time_ms: Date.now() - startTime,
            scanners_used: scannersUsed,
            metrics
        };
    }

    /**
     * Check if any scanner is available
     */
    async hasAvailableScanners(): Promise<boolean> {
        for (const scanner of this.scanners.values()) {
            if (await scanner.isAvailable()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Get available scanners with versions
     */
    async getAvailableScanners(): Promise<{ type: ScannerType; version: string }[]> {
        const available = [];

        for (const [type, scanner] of this.scanners) {
            if (await scanner.isAvailable()) {
                const version = await scanner.getVersion();
                available.push({ type, version });
            }
        }

        return available;
    }

    /**
     * Run multiple scans for consistency evaluation (3 runs)
     */
    async scanMultipleRuns(code: string, runs: number = 3, options?: {
        severityFilter?: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
        scanners?: ScannerType[];
    }): Promise<MultiRunScanResult> {
        console.log(`\n🔄 Running ${runs} scans for consistency evaluation...`);

        const results: ScanResult[] = [];
        const times: number[] = [];

        for (let i = 1; i <= runs; i++) {
            console.log(`  Run ${i}/${runs}...`);
            const result = await this.scanAll(code, options);
            results.push(result);
            times.push(result.scan_time_ms);
        }

        // Calculate statistics
        const avgTime = times.reduce((a, b) => a + b, 0) / times.length;
        const variance = times.reduce((sum, time) => sum + Math.pow(time - avgTime, 2), 0) / times.length;

        // Find consistent issues (found in ALL runs)
        const consistentIssues = this.findConsistentIssues(results);

        // Collect all unique issues
        const allIssues = this.collectAllIssues(results);

        console.log(`  ✅ Complete! Avg time: ${Math.round(avgTime)}ms, Variance: ${Math.round(variance)}ms`);
        console.log(`  📊 Consistent issues: ${consistentIssues.length}/${allIssues.length}`);

        return {
            total_runs: runs,
            successful_runs: results.filter(r => r.status !== 'error').length,
            avg_time_ms: avgTime,
            time_variance_ms: variance,
            consistent_issues: consistentIssues,
            all_issues: allIssues,
            final_result: results[results.length - 1],
            runs: results
        };
    }

    /**
     * Find issues that appear in ALL runs
     */
    private findConsistentIssues(results: ScanResult[]): SecurityIssue[] {
        if (results.length === 0) return [];

        const issueMap = new Map<string, number>();

        // Count how many times each issue appears
        for (const result of results) {
            const seenInThisRun = new Set<string>();

            for (const issue of result.issues) {
                const key = this.normalizeIssueKey(issue);
                if (!seenInThisRun.has(key)) {
                    issueMap.set(key, (issueMap.get(key) || 0) + 1);
                    seenInThisRun.add(key);
                }
            }
        }

        // Filter to issues that appear in ALL runs
        const consistent: SecurityIssue[] = [];
        const firstRun = results[0];

        for (const issue of firstRun.issues) {
            const key = this.normalizeIssueKey(issue);
            if (issueMap.get(key) === results.length) {
                consistent.push(issue);
            }
        }

        return consistent;
    }

    /**
     * Collect all unique issues across runs
     */
    private collectAllIssues(results: ScanResult[]): SecurityIssue[] {
        const issueMap = new Map<string, SecurityIssue>();

        for (const result of results) {
            for (const issue of result.issues) {
                const key = this.normalizeIssueKey(issue);
                if (!issueMap.has(key)) {
                    issueMap.set(key, issue);
                }
            }
        }

        return Array.from(issueMap.values());
    }

    /**
     * Normalize issue for comparison across runs
     */
    private normalizeIssueKey(issue: SecurityIssue): string {
        return `${issue.id}_${issue.resource}_${issue.severity}_${issue.title}`.toLowerCase();
    }
}
