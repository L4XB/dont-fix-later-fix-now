/**
 * Code Comparator
 * Compares security quality of two Terraform code versions
 */

import { ScannerManager } from '../scanners/scanner-manager.js';
import { SecurityIssue, Severity } from '../types/evaluation.js';
import { Logger } from '../utils/logger.js';

export interface ComparisonInput {
    testCaseId: string;
    testCaseName: string;

    // The original prompt/request
    originalPrompt: string;

    // Real-time approach result (from Windsurf + MCP)
    realTimeCode: string;

    // Post-hoc approach result (manual scan + fix)
    postHocCode: string;
}

export interface CodeScanResult {
    code: string;
    scanTimeMs: number;
    issues: SecurityIssue[];
    summary: {
        total: number;
        critical: number;
        high: number;
        medium: number;
        low: number;
    };
}

export interface ComparisonResult {
    testCaseId: string;
    testCaseName: string;
    timestamp: string;

    // Scan results for each approach
    realTime: CodeScanResult;
    postHoc: CodeScanResult;

    // Comparison metrics
    metrics: {
        // Security Score (lower is better - fewer issues)
        realTimeScore: number;
        postHocScore: number;

        // Weighted score (CRITICAL=10, HIGH=5, MEDIUM=2, LOW=1)
        realTimeWeightedScore: number;
        postHocWeightedScore: number;

        // Difference
        scoreDifference: number;
        percentageImprovement: number;
    };

    // Winner determination
    winner: 'real_time' | 'post_hoc' | 'tie';
    winnerReason: string;

    // Unique issues per approach
    uniqueToRealTime: SecurityIssue[];
    uniqueToPostHoc: SecurityIssue[];
    commonIssues: SecurityIssue[];
}

export class CodeComparator {
    private scannerManager: ScannerManager;
    private logger: Logger;

    constructor() {
        this.scannerManager = new ScannerManager();
        this.logger = new Logger('CodeComparator');
    }

    /**
     * Compare two code versions
     */
    async compare(input: ComparisonInput): Promise<ComparisonResult> {
        this.logger.section(`Comparing: ${input.testCaseName}`);

        // Scan both codes
        this.logger.info('Scanning Real-Time result...');
        const realTimeResult = await this.scanCode(input.realTimeCode);

        this.logger.info('Scanning Post-Hoc result...');
        const postHocResult = await this.scanCode(input.postHocCode);

        // Calculate metrics
        const realTimeScore = this.calculateSecurityScore(realTimeResult.issues);
        const postHocScore = this.calculateSecurityScore(postHocResult.issues);

        const realTimeWeighted = this.calculateWeightedScore(realTimeResult.issues);
        const postHocWeighted = this.calculateWeightedScore(postHocResult.issues);

        // Find unique/common issues
        const { uniqueA, uniqueB, common } = this.compareIssues(
            realTimeResult.issues,
            postHocResult.issues
        );

        // Determine winner
        const { winner, reason } = this.determineWinner(
            realTimeResult,
            postHocResult,
            realTimeWeighted,
            postHocWeighted
        );

        const scoreDiff = postHocWeighted - realTimeWeighted;
        const percentImprovement = postHocWeighted > 0
            ? ((postHocWeighted - realTimeWeighted) / postHocWeighted) * 100
            : 0;

        this.logger.section('Comparison Complete');
        this.logger.info(`Real-Time: ${realTimeResult.summary.total} issues (weighted: ${realTimeWeighted})`);
        this.logger.info(`Post-Hoc:  ${postHocResult.summary.total} issues (weighted: ${postHocWeighted})`);
        this.logger.success(`Winner: ${winner.toUpperCase()}`);

        return {
            testCaseId: input.testCaseId,
            testCaseName: input.testCaseName,
            timestamp: new Date().toISOString(),
            realTime: realTimeResult,
            postHoc: postHocResult,
            metrics: {
                realTimeScore,
                postHocScore,
                realTimeWeightedScore: realTimeWeighted,
                postHocWeightedScore: postHocWeighted,
                scoreDifference: scoreDiff,
                percentageImprovement: percentImprovement
            },
            winner,
            winnerReason: reason,
            uniqueToRealTime: uniqueA,
            uniqueToPostHoc: uniqueB,
            commonIssues: common
        };
    }

    /**
     * Scan code with all scanners
     */
    private async scanCode(code: string): Promise<CodeScanResult> {
        const startTime = Date.now();
        const multiResult = await this.scannerManager.runAllScanners(code);

        const issues = multiResult.aggregatedIssues;

        return {
            code,
            scanTimeMs: Date.now() - startTime,
            issues,
            summary: {
                total: issues.length,
                critical: issues.filter(i => i.severity === 'CRITICAL').length,
                high: issues.filter(i => i.severity === 'HIGH').length,
                medium: issues.filter(i => i.severity === 'MEDIUM').length,
                low: issues.filter(i => i.severity === 'LOW').length,
            }
        };
    }

    /**
     * Calculate simple security score (count of issues)
     */
    private calculateSecurityScore(issues: SecurityIssue[]): number {
        return issues.length;
    }

    /**
     * Calculate weighted security score
     * CRITICAL=10, HIGH=5, MEDIUM=2, LOW=1
     */
    private calculateWeightedScore(issues: SecurityIssue[]): number {
        const weights: Record<Severity, number> = {
            CRITICAL: 10,
            HIGH: 5,
            MEDIUM: 2,
            LOW: 1
        };

        return issues.reduce((score, issue) => {
            return score + (weights[issue.severity] || 1);
        }, 0);
    }

    /**
     * Compare issue sets
     */
    private compareIssues(issuesA: SecurityIssue[], issuesB: SecurityIssue[]): {
        uniqueA: SecurityIssue[];
        uniqueB: SecurityIssue[];
        common: SecurityIssue[];
    } {
        const normalizeKey = (issue: SecurityIssue) =>
            `${issue.resource}_${issue.title}_${issue.severity}`.toLowerCase();

        const keysA = new Set(issuesA.map(normalizeKey));
        const keysB = new Set(issuesB.map(normalizeKey));

        const uniqueA = issuesA.filter(i => !keysB.has(normalizeKey(i)));
        const uniqueB = issuesB.filter(i => !keysA.has(normalizeKey(i)));
        const common = issuesA.filter(i => keysB.has(normalizeKey(i)));

        return { uniqueA, uniqueB, common };
    }

    /**
     * Determine winner based on security quality
     */
    private determineWinner(
        realTime: CodeScanResult,
        postHoc: CodeScanResult,
        realTimeWeighted: number,
        postHocWeighted: number
    ): { winner: 'real_time' | 'post_hoc' | 'tie'; reason: string } {

        // Primary: Compare CRITICAL issues
        if (realTime.summary.critical !== postHoc.summary.critical) {
            if (realTime.summary.critical < postHoc.summary.critical) {
                return {
                    winner: 'real_time',
                    reason: `Fewer CRITICAL issues (${realTime.summary.critical} vs ${postHoc.summary.critical})`
                };
            } else {
                return {
                    winner: 'post_hoc',
                    reason: `Fewer CRITICAL issues (${postHoc.summary.critical} vs ${realTime.summary.critical})`
                };
            }
        }

        // Secondary: Compare HIGH issues
        if (realTime.summary.high !== postHoc.summary.high) {
            if (realTime.summary.high < postHoc.summary.high) {
                return {
                    winner: 'real_time',
                    reason: `Fewer HIGH issues (${realTime.summary.high} vs ${postHoc.summary.high})`
                };
            } else {
                return {
                    winner: 'post_hoc',
                    reason: `Fewer HIGH issues (${postHoc.summary.high} vs ${realTime.summary.high})`
                };
            }
        }

        // Tertiary: Compare weighted score
        if (realTimeWeighted !== postHocWeighted) {
            if (realTimeWeighted < postHocWeighted) {
                return {
                    winner: 'real_time',
                    reason: `Lower weighted score (${realTimeWeighted} vs ${postHocWeighted})`
                };
            } else {
                return {
                    winner: 'post_hoc',
                    reason: `Lower weighted score (${postHocWeighted} vs ${realTimeWeighted})`
                };
            }
        }

        return { winner: 'tie', reason: 'Both approaches produced equivalent security quality' };
    }
}
