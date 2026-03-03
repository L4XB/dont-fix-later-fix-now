/**
 * Consensus Builder
 * Builds ground truth from multiple scanner results
 */

import { ConsensusIssue, GroundTruth, SecurityIssue, Severity } from '../types/evaluation.js';
import { ScannerResult } from '../types/scanner.js';
import { Logger } from '../utils/logger.js';

export class ConsensusBuilder {
    private logger: Logger;
    private consensusThreshold: number;

    constructor(consensusThreshold: number = 2) {
        this.logger = new Logger('ConsensusBuilder');
        this.consensusThreshold = consensusThreshold;
    }

    /**
     * Build ground truth from multiple scanner results
     */
    buildGroundTruth(testCaseId: string, scannerResults: ScannerResult[]): GroundTruth {
        this.logger.info(`Building ground truth for ${testCaseId}`);

        const issueMap = new Map<string, ConsensusIssue>();

        // Collect all issues from all scanners
        for (const result of scannerResults) {
            if (!result.success) continue;

            for (const issue of result.issues) {
                const normalizedId = this.normalizeIssueId(issue);

                if (!issueMap.has(normalizedId)) {
                    issueMap.set(normalizedId, {
                        ...issue,
                        foundBy: [],
                        confidence: 0,
                        isConsensus: false
                    });
                }

                const consensusIssue = issueMap.get(normalizedId)!;

                // Add scanner to foundBy list if not already there
                if (issue.scanner && !consensusIssue.foundBy.includes(issue.scanner)) {
                    consensusIssue.foundBy.push(issue.scanner);
                }

                consensusIssue.confidence = consensusIssue.foundBy.length;

                // Determine if this is consensus
                consensusIssue.isConsensus =
                    consensusIssue.confidence >= this.consensusThreshold ||
                    consensusIssue.severity === 'CRITICAL';
            }
        }

        // Separate consensus and low-confidence issues
        const allIssues = Array.from(issueMap.values());
        const consensusIssues = allIssues.filter(i => i.isConsensus);
        const lowConfidenceIssues = allIssues.filter(i => !i.isConsensus);

        this.logger.info(`Found ${consensusIssues.length} consensus issues, ${lowConfidenceIssues.length} low-confidence`);

        return {
            testCaseId,
            timestamp: new Date().toISOString(),
            scannersUsed: scannerResults.filter(r => r.success).map(r => r.scanner),
            consensusThreshold: this.consensusThreshold,
            consensusIssues,
            lowConfidenceIssues,
            totalConsensus: consensusIssues.length,
            bySeverity: this.countBySeverity(consensusIssues)
        };
    }

    /**
     * Normalize issue ID for matching across scanners
     */
    private normalizeIssueId(issue: SecurityIssue): string {
        const resource = (issue.resource || 'unknown').toLowerCase();
        const severity = issue.severity;
        const category = this.extractCategory(issue.description || issue.title);

        return `${resource}_${severity}_${category}`;
    }

    /**
     * Extract general category from issue description
     */
    private extractCategory(description: string): string {
        const desc = description.toLowerCase();

        if (desc.includes('encrypt')) return 'encryption';
        if (desc.includes('public') || desc.includes('open')) return 'exposure';
        if (desc.includes('logging') || desc.includes('log')) return 'logging';
        if (desc.includes('version')) return 'versioning';
        if (desc.includes('access') || desc.includes('iam')) return 'access_control';
        if (desc.includes('network') || desc.includes('security group')) return 'network';
        if (desc.includes('backup')) return 'backup';
        if (desc.includes('monitoring')) return 'monitoring';

        return 'other';
    }

    /**
     * Count issues by severity
     */
    private countBySeverity(issues: ConsensusIssue[]): Record<Severity, number> {
        return {
            CRITICAL: issues.filter(i => i.severity === 'CRITICAL').length,
            HIGH: issues.filter(i => i.severity === 'HIGH').length,
            MEDIUM: issues.filter(i => i.severity === 'MEDIUM').length,
            LOW: issues.filter(i => i.severity === 'LOW').length
        };
    }
}
