/**
 * Metrics Calculator
 * Calculates precision, recall, F1, and other evaluation metrics
 */

import { AggregatedResults, ApproachMetrics, GroundTruth, SecurityIssue } from '../types/evaluation.js';
import { Logger } from '../utils/logger.js';

export class MetricsCalculator {
    private logger: Logger;

    constructor() {
        this.logger = new Logger('MetricsCalculator');
    }

    /**
     * Calculate metrics for one approach against ground truth
     */
    calculateMetrics(results: AggregatedResults, groundTruth: GroundTruth): ApproachMetrics {
        this.logger.info(`Calculating metrics for ${results.approach}`);

        // Calculate security quality metrics
        const securityMetrics = this.calculateSecurityMetrics(results, groundTruth);

        // Performance metrics are already in results
        const performanceMetrics = {
            avgTimeMs: results.avgTimeMs,
            timeVarianceMs: results.timeVarianceMs,
            avgIterations: results.avgIterations,
            avgContextSwitches: results.avgContextSwitches,
            scansPerformed: results.totalRuns
        };

        // Calculate overall score
        const scoreBreakdown = this.calculateScoreBreakdown(securityMetrics, performanceMetrics, results.approach);
        const overallScore = this.calculateOverallScore(scoreBreakdown);

        return {
            securityMetrics,
            performanceMetrics,
            overallScore,
            scoreBreakdown
        };
    }

    /**
     * Calculate security quality metrics
     */
    private calculateSecurityMetrics(results: AggregatedResults, groundTruth: GroundTruth) {
        const found = new Set(results.allIssuesFound.map(i => this.normalizeIssueId(i)));
        const expected = new Set(groundTruth.consensusIssues.map(i => this.normalizeIssueId(i)));

        // True Positives: Found AND in ground truth
        const truePositivesSet = new Set(Array.from(found).filter(id => expected.has(id)));
        const truePositives = truePositivesSet.size;

        // False Positives: Found but NOT in ground truth
        const falsePositives = Array.from(found).filter(id => !expected.has(id)).length;

        // False Negatives: In ground truth but NOT found
        const falseNegatives = Array.from(expected).filter(id => !found.has(id)).length;

        // Precision = TP / (TP + FP)
        const precision = truePositives + falsePositives > 0
            ? truePositives / (truePositives + falsePositives)
            : 0;

        // Recall = TP / (TP + FN)
        const recall = truePositives + falseNegatives > 0
            ? truePositives / (truePositives + falseNegatives)
            : 0;

        // F1 Score = 2 * (precision * recall) / (precision + recall)
        const f1Score = precision + recall > 0
            ? 2 * (precision * recall) / (precision + recall)
            : 0;

        // Critical Recall: Recall for CRITICAL issues only
        const criticalRecall = this.calculateCriticalRecall(results, groundTruth);

        return {
            truePositives,
            falsePositives,
            falseNegatives,
            precision,
            recall,
            f1Score,
            criticalRecall
        };
    }

    /**
     * Calculate recall for CRITICAL severity issues
     */
    private calculateCriticalRecall(results: AggregatedResults, groundTruth: GroundTruth): number {
        const criticalExpected = groundTruth.consensusIssues
            .filter(i => i.severity === 'CRITICAL')
            .map(i => this.normalizeIssueId(i));

        const criticalFound = results.allIssuesFound
            .filter(i => i.severity === 'CRITICAL')
            .map(i => this.normalizeIssueId(i));

        if (criticalExpected.length === 0) {
            return 1.0; // Perfect score if no critical issues expected
        }

        const criticalTP = criticalFound.filter(id => criticalExpected.includes(id)).length;
        return criticalTP / criticalExpected.length;
    }

    /**
     * Calculate score breakdown
     */
    private calculateScoreBreakdown(
        securityMetrics: any,
        performanceMetrics: any,
        approach: string
    ): { securityQuality: number; efficiency: number; consistency: number; ux: number } {
        // Security Quality (40%)
        // Based on F1 score and critical recall
        const securityQuality = (securityMetrics.f1Score * 0.7) + (securityMetrics.criticalRecall * 0.3);

        // Efficiency (30%)
        // Based on time (normalized to 60 seconds max)
        const maxTime = 60000; // 60 seconds
        const timeScore = Math.max(0, 1 - (performanceMetrics.avgTimeMs / maxTime));
        const efficiency = timeScore;

        // Consistency (20%)
        // Based on time variance (normalized)
        const consistencyScore = Math.max(0, 1 - (performanceMetrics.timeVarianceMs / maxTime));
        const consistency = consistencyScore;

        // UX (10%)
        // Real-time has better UX (no context switches)
        const ux = approach === 'real_time' ? 1.0 : 0.5;

        return {
            securityQuality,
            efficiency,
            consistency,
            ux
        };
    }

    /**
     * Calculate overall weighted score
     */
    private calculateOverallScore(scoreBreakdown: any): number {
        const weights = {
            securityQuality: 0.40,
            efficiency: 0.30,
            consistency: 0.20,
            ux: 0.10
        };

        return (
            scoreBreakdown.securityQuality * weights.securityQuality +
            scoreBreakdown.efficiency * weights.efficiency +
            scoreBreakdown.consistency * weights.consistency +
            scoreBreakdown.ux * weights.ux
        );
    }

    /**
     * Normalize issue ID for comparison
     */
    private normalizeIssueId(issue: SecurityIssue): string {
        const resource = (issue.resource || 'unknown').toLowerCase();
        const severity = issue.severity;
        const desc = (issue.description || issue.title || '').toLowerCase();

        let category = 'other';
        if (desc.includes('encrypt')) category = 'encryption';
        else if (desc.includes('public') || desc.includes('open')) category = 'exposure';
        else if (desc.includes('logging')) category = 'logging';
        else if (desc.includes('version')) category = 'versioning';
        else if (desc.includes('access')) category = 'access_control';

        return `${resource}_${severity}_${category}`;
    }

    /**
     * Aggregate results from multiple runs
     */
    aggregateRuns(runs: any[], approach: string): AggregatedResults {
        const totalRuns = runs.length;
        const successfulRuns = runs.filter(r => r.success).length;

        // Calculate averages
        const avgTimeMs = this.average(runs.map(r => r.totalTimeMs));
        const avgIterations = this.average(runs.map(r => r.iterations));
        const avgContextSwitches = this.average(runs.map(r => r.contextSwitches || 0));

        // Calculate variance
        const timeVarianceMs = this.variance(runs.map(r => r.totalTimeMs));
        const iterationsVariance = this.variance(runs.map(r => r.iterations));

        // Collect all issues
        const allIssuesFound = runs.flatMap(r => r.issuesFound || []);

        // Find consistent issues (found in all runs)
        const issueCountMap = new Map<string, number>();
        for (const issue of allIssuesFound) {
            const id = this.normalizeIssueId(issue);
            issueCountMap.set(id, (issueCountMap.get(id) || 0) + 1);
        }

        const consistentIssues = allIssuesFound.filter(issue => {
            const id = this.normalizeIssueId(issue);
            return issueCountMap.get(id) === totalRuns;
        });

        const inconsistentIssues = allIssuesFound.filter(issue => {
            const id = this.normalizeIssueId(issue);
            const count = issueCountMap.get(id) || 0;
            return count > 0 && count < totalRuns;
        });

        // Final vulnerabilities from last run
        const lastRun = runs[runs.length - 1];
        const finalVulnerabilities = lastRun.finalVulnerabilities || {
            total: 0,
            bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }
        };

        return {
            testCaseId: runs[0].testCaseId,
            approach: approach as any,
            totalRuns,
            successfulRuns,
            avgTimeMs,
            avgIterations,
            avgContextSwitches,
            timeVarianceMs,
            iterationsVariance,
            allIssuesFound,
            consistentIssues,
            inconsistentIssues,
            finalVulnerabilities
        };
    }

    private average(arr: number[]): number {
        if (arr.length === 0) return 0;
        return arr.reduce((a, b) => a + b, 0) / arr.length;
    }

    private variance(arr: number[]): number {
        if (arr.length === 0) return 0;
        const avg = this.average(arr);
        return this.average(arr.map(x => Math.pow(x - avg, 2)));
    }
}
