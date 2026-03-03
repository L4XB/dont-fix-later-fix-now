/**
 * Core Evaluation Types
 * Scientific evaluation framework for IaC security scanning
 */

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type EvaluationApproach = 'real_time' | 'post_hoc';
export type TestCaseComplexity = 'simple' | 'medium' | 'complex';

/**
 * Security Issue found by scanners
 */
export interface SecurityIssue {
    id: string;
    severity: Severity;
    resource: string;
    title: string;
    description: string;
    file?: string;
    line?: number;
    scanner?: string;
}

/**
 * Single test case configuration
 */
export interface TestCase {
    id: string;
    name: string;
    complexity: TestCaseComplexity;
    description: string;
    terraformCode: string;
    expectedIssues?: string[]; // Optional: known vulnerabilities
    metadata?: Record<string, any>;
}

/**
 * Results from a single evaluation run
 */
export interface EvaluationRun {
    runId: string;
    testCaseId: string;
    approach: EvaluationApproach;
    runNumber: number; // 1, 2, or 3 for consistency
    timestamp: string;

    // Timing metrics
    totalTimeMs: number;
    parseTimeMs: number;
    scanTimeMs: number;

    // Process metrics
    iterations: number;
    contextSwitches: number;
    scansPerformed: number;

    // Results
    issuesFound: SecurityIssue[];
    finalVulnerabilities: {
        total: number;
        bySeverity: Record<Severity, number>;
    };

    // Success/failure
    success: boolean;
    error?: string;
}

/**
 * Aggregated results from multiple runs of same test case
 */
export interface AggregatedResults {
    testCaseId: string;
    approach: EvaluationApproach;
    totalRuns: number;
    successfulRuns: number;

    // Average metrics
    avgTimeMs: number;
    avgIterations: number;
    avgContextSwitches: number;

    // Variance (for consistency)
    timeVarianceMs: number;
    iterationsVariance: number;

    // Aggregated issues
    allIssuesFound: SecurityIssue[];
    consistentIssues: SecurityIssue[]; // Found in all runs
    inconsistentIssues: SecurityIssue[]; // Found in some runs

    // Final metrics
    finalVulnerabilities: {
        total: number;
        bySeverity: Record<Severity, number>;
    };
}

/**
 * Complete evaluation session
 */
export interface EvaluationSession {
    sessionId: string;
    timestamp: string;
    configuration: EvaluationConfig;
    testCases: TestCase[];
    results: EvaluationResult[];
    summary: EvaluationSummary;
}

/**
 * Evaluation configuration
 */
export interface EvaluationConfig {
    runsPerTestCase: number;
    approaches: EvaluationApproach[];
    scannersToUse: string[];
    outputFormats: ('json' | 'html' | 'csv')[];
    resultsDirectory: string;
}

/**
 * Single test case evaluation result (both approaches)
 */
export interface EvaluationResult {
    testCase: TestCase;
    groundTruth: GroundTruth;
    realTime?: AggregatedResults;
    postHoc?: AggregatedResults;
    comparison?: ComparisonResult;
}

/**
 * Ground truth from multi-scanner consensus
 */
export interface GroundTruth {
    testCaseId: string;
    timestamp: string;
    scannersUsed: string[];
    consensusThreshold: number; // Min scanners to confirm issue

    consensusIssues: ConsensusIssue[];
    lowConfidenceIssues: ConsensusIssue[];

    totalConsensus: number;
    bySeverity: Record<Severity, number>;
}

/**
 * Issue with consensus information
 */
export interface ConsensusIssue extends SecurityIssue {
    foundBy: string[]; // List of scanners that found it
    confidence: number; // Number of scanners (1-5)
    isConsensus: boolean; // confidence >= threshold
}

/**
 * Comparison between real-time and post-hoc
 */
export interface ComparisonResult {
    testCaseId: string;
    timestamp: string;

    groundTruth: {
        totalIssues: number;
        bySeverity: Record<Severity, number>;
    };

    realTime: ApproachMetrics;
    postHoc: ApproachMetrics;

    winner: EvaluationApproach | 'tie';
    scoreDifference: number;
}

/**
 * Metrics for one approach
 */
export interface ApproachMetrics {
    // Security quality metrics
    securityMetrics: {
        truePositives: number;
        falsePositives: number;
        falseNegatives: number;
        precision: number; // TP / (TP + FP)
        recall: number; // TP / (TP + FN)
        f1Score: number; // Harmonic mean
        criticalRecall: number; // Recall for CRITICAL issues only
    };

    // Performance metrics
    performanceMetrics: {
        avgTimeMs: number;
        timeVarianceMs: number;
        avgIterations: number;
        avgContextSwitches: number;
        scansPerformed: number;
    };

    // Overall score (0-1)
    overallScore: number;
    scoreBreakdown: {
        securityQuality: number; // 40% weight
        efficiency: number; // 30% weight
        consistency: number; // 20% weight
        ux: number; // 10% weight
    };
}

/**
 * Overall evaluation summary
 */
export interface EvaluationSummary {
    totalTestCases: number;
    totalRuns: number;
    successRate: number;

    realTimeWins: number;
    postHocWins: number;
    ties: number;

    avgRealTimeScore: number;
    avgPostHocScore: number;

    overallWinner: EvaluationApproach | 'inconclusive';
    confidenceLevel: 'low' | 'medium' | 'high';

    recommendations: string[];
}

/**
 * Export configuration for scientific reproducibility
 */
export interface ReproducibilityMetadata {
    evaluationVersion: string;
    timestamp: string;
    environment: {
        nodeVersion: string;
        platform: string;
        scannersVersions: Record<string, string>;
    };
    configuration: EvaluationConfig;
    datasetInfo: {
        testCases: number;
        sources: string[];
        checksums?: Record<string, string>;
    };
}
