/**
 * Single Code Scanner
 * Scans one Terraform file and outputs detailed results
 * This is what you use to evaluate each approach's final code
 */

import { ScannerManager } from './scanners/scanner-manager.js';
import { TerraformValidationResult, TerraformValidator } from './terraform/validator.js';
import { SecurityIssue, Severity } from './types/evaluation.js';

export interface SingleScanResult {
    timestamp: string;
    scanTimeMs: number;

    // Multi-run info
    runsPerformed: number;

    // Scanner info
    scannersUsed: string[];
    scannersAvailable: number;
    scannersFailed: number;

    // Issue summary (consistent issues only)
    summary: {
        total: number;
        critical: number;
        high: number;
        medium: number;
        low: number;
    };

    // Weighted score (lower = more secure)
    // CRITICAL=10, HIGH=5, MEDIUM=2, LOW=1
    weightedScore: number;

    // Consistent issues (found in ALL runs)
    issues: SecurityIssue[];

    // All issues ever found (including non-consistent)
    allIssuesFound: number;

    // Issues by category
    byCategory: Record<string, number>;

    // Issues by scanner
    byScanner: Record<string, number>;

    // Consistency rate
    consistencyRate: number;

    // Terraform validation results
    terraformValidation?: TerraformValidationResult;
}

export class SingleScanner {
    private scannerManager: ScannerManager;
    private terraformValidator: TerraformValidator;

    constructor() {
        this.scannerManager = new ScannerManager();
        this.terraformValidator = new TerraformValidator();
    }

    private readonly RUNS_PER_SCAN = 10;

    /**
     * Scan a single piece of Terraform code (10 runs for consistency)
     * @param code - Terraform code to scan
     * @param options - Optional settings
     * @param options.skipTerraformValidation - Skip terraform init/validate/plan
     * @param options.directory - If provided, run terraform validation on this directory
     */
    async scan(code: string, options?: { skipTerraformValidation?: boolean; directory?: string }): Promise<SingleScanResult> {
        const startTime = Date.now();

        console.log(`\n🔄 Running ${this.RUNS_PER_SCAN} scans for consistency...\n`);

        // Run scanners multiple times
        const allRuns: SecurityIssue[][] = [];
        let lastResult: Awaited<ReturnType<typeof this.scannerManager.runAllScanners>> | null = null;

        for (let run = 1; run <= this.RUNS_PER_SCAN; run++) {
            console.log(`   Run ${run}/${this.RUNS_PER_SCAN}...`);
            const multiResult = await this.scannerManager.runAllScanners(code);
            allRuns.push(multiResult.aggregatedIssues);
            lastResult = multiResult;
        }

        // Find consistent issues (found in ALL runs)
        const consistentIssues = this.findConsistentIssues(allRuns);
        const allUniqueIssues = this.getAllUniqueIssues(allRuns);

        const scanTimeMs = Date.now() - startTime;

        console.log(`\n   ✅ Complete! ${consistentIssues.length}/${allUniqueIssues.length} issues consistent across all runs`);

        // Calculate summary from consistent issues only
        const summary = {
            total: consistentIssues.length,
            critical: consistentIssues.filter(i => i.severity === 'CRITICAL').length,
            high: consistentIssues.filter(i => i.severity === 'HIGH').length,
            medium: consistentIssues.filter(i => i.severity === 'MEDIUM').length,
            low: consistentIssues.filter(i => i.severity === 'LOW').length,
        };

        // Calculate weighted score
        const weights: Record<Severity, number> = {
            CRITICAL: 10,
            HIGH: 5,
            MEDIUM: 2,
            LOW: 1
        };

        const weightedScore = consistentIssues.reduce((score, issue) => {
            return score + (weights[issue.severity] || 1);
        }, 0);

        // Group by category
        const byCategory: Record<string, number> = {};
        for (const issue of consistentIssues) {
            const category = this.categorizeIssue(issue);
            byCategory[category] = (byCategory[category] || 0) + 1;
        }

        // Group by scanner
        const byScanner: Record<string, number> = {};
        for (const issue of consistentIssues) {
            const scanner = issue.scanner || 'unknown';
            byScanner[scanner] = (byScanner[scanner] || 0) + 1;
        }

        // Get scanner info from last run
        const scannersUsed = lastResult?.results
            .filter(r => r.success)
            .map(r => r.scanner) || [];

        const consistencyRate = allUniqueIssues.length > 0
            ? consistentIssues.length / allUniqueIssues.length
            : 1.0;

        // Run terraform validation (unless skipped)
        let terraformValidation: TerraformValidationResult | undefined;
        if (!options?.skipTerraformValidation) {
            const tfAvailable = await this.terraformValidator.isAvailable();
            if (tfAvailable) {
                console.log('\n🔧 Running Terraform validation...');
                // Use directory if provided, otherwise validate code string
                if (options?.directory) {
                    terraformValidation = await this.terraformValidator.validateDirectory(options.directory);
                } else {
                    terraformValidation = await this.terraformValidator.validateCode(code);
                }
                console.log(`   Init: ${terraformValidation.initSuccess ? '✅' : '❌'}`);
                console.log(`   Validate: ${terraformValidation.validateSuccess ? '✅' : '❌'}`);
                console.log(`   Plan: ${terraformValidation.planSuccess ? '✅' : '❌'}`);
            } else {
                console.log('\n⚠️  Terraform not available, skipping validation');
            }
        }

        return {
            timestamp: new Date().toISOString(),
            scanTimeMs,
            runsPerformed: this.RUNS_PER_SCAN,
            scannersUsed,
            scannersAvailable: lastResult?.scannersSucceeded || 0,
            scannersFailed: lastResult?.scannersFailed || 0,
            summary,
            weightedScore,
            issues: consistentIssues,
            allIssuesFound: allUniqueIssues.length,
            byCategory,
            byScanner,
            consistencyRate,
            terraformValidation
        };
    }

    /**
     * Find issues that appear in ALL runs
     */
    private findConsistentIssues(runs: SecurityIssue[][]): SecurityIssue[] {
        if (runs.length === 0) return [];

        const issueCount = new Map<string, number>();
        const issueMap = new Map<string, SecurityIssue>();

        for (const run of runs) {
            const seenInRun = new Set<string>();
            for (const issue of run) {
                const key = this.normalizeIssueKey(issue);
                if (!seenInRun.has(key)) {
                    seenInRun.add(key);
                    issueCount.set(key, (issueCount.get(key) || 0) + 1);
                    if (!issueMap.has(key)) {
                        issueMap.set(key, issue);
                    }
                }
            }
        }

        // Return issues found in ALL runs
        const consistent: SecurityIssue[] = [];
        for (const [key, count] of issueCount) {
            if (count === runs.length) {
                consistent.push(issueMap.get(key)!);
            }
        }

        return consistent;
    }

    /**
     * Get all unique issues across all runs
     */
    private getAllUniqueIssues(runs: SecurityIssue[][]): SecurityIssue[] {
        const issueMap = new Map<string, SecurityIssue>();

        for (const run of runs) {
            for (const issue of run) {
                const key = this.normalizeIssueKey(issue);
                if (!issueMap.has(key)) {
                    issueMap.set(key, issue);
                }
            }
        }

        return Array.from(issueMap.values());
    }

    /**
     * Normalize issue for comparison
     */
    private normalizeIssueKey(issue: SecurityIssue): string {
        return `${issue.resource}_${issue.severity}_${issue.title}`.toLowerCase();
    }

    /**
     * Categorize an issue based on its description
     */
    private categorizeIssue(issue: SecurityIssue): string {
        const desc = (issue.description + ' ' + issue.title).toLowerCase();

        if (desc.includes('encrypt')) return 'encryption';
        if (desc.includes('public') || desc.includes('exposed')) return 'exposure';
        if (desc.includes('logging') || desc.includes('log')) return 'logging';
        if (desc.includes('version')) return 'versioning';
        if (desc.includes('access') || desc.includes('iam') || desc.includes('permission')) return 'access_control';
        if (desc.includes('network') || desc.includes('security group') || desc.includes('cidr')) return 'networking';
        if (desc.includes('backup') || desc.includes('recovery')) return 'backup';

        return 'other';
    }
}
