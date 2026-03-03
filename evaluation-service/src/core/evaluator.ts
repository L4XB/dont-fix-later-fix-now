/**
 * Core Evaluator
 * Main orchestrator for the complete evaluation workflow
 */

import { ConsensusBuilder } from '../ground-truth/consensus-builder.js';
// MetricsCalculator not used in new workflow - see SingleScanner
import { JSONReporter } from '../reports/json-reporter.js';
import { ScannerManager } from '../scanners/scanner-manager.js';
import {
    EvaluationConfig,
    EvaluationResult,
    EvaluationSession,
    EvaluationSummary,
    TestCase
} from '../types/evaluation.js';
import { discoverTestCases, readTerraformFile } from '../utils/file-utils.js';
import { Logger } from '../utils/logger.js';

export class Evaluator {
    private scannerManager: ScannerManager;
    private consensusBuilder: ConsensusBuilder;
    private jsonReporter: JSONReporter;
    private logger: Logger;

    constructor() {
        this.scannerManager = new ScannerManager();
        this.consensusBuilder = new ConsensusBuilder(2); // Consensus threshold = 2
        this.jsonReporter = new JSONReporter();
        this.logger = new Logger('Evaluator');
    }

    /**
     * Run complete evaluation
     */
    async runEvaluation(config: EvaluationConfig, testCases: TestCase[]): Promise<EvaluationSession> {
        this.logger.section('🚀 Starting Evaluation');
        this.logger.info(`Test cases: ${testCases.length}`);
        this.logger.info(`Runs per test: ${config.runsPerTestCase}`);
        this.logger.info(`Approaches: ${config.approaches.join(', ')}`);

        const sessionId = `eval_${Date.now()}`;
        const results: EvaluationResult[] = [];

        // Check scanner availability first
        this.logger.section('Checking Scanner Availability');
        const scannerStatus = await this.scannerManager.checkAvailableScanners();
        const availableScanners = scannerStatus.filter(s => s.available).length;

        if (availableScanners === 0) {
            throw new Error('No scanners available! Please install at least one scanner.');
        }

        this.logger.success(`${availableScanners}/5 scanners available`);

        // Evaluate each test case
        for (let i = 0; i < testCases.length; i++) {
            const testCase = testCases[i];
            this.logger.section(`Test Case ${i + 1}/${testCases.length}: ${testCase.name}`);

            try {
                const result = await this.evaluateTestCase(testCase, config);
                results.push(result);
                this.logger.success(`Test case ${testCase.name} completed`);
            } catch (error) {
                this.logger.error(`Test case ${testCase.name} failed`, error as Error);
            }

            // Progress
            this.logger.progress(i + 1, testCases.length, testCase.name);
        }

        // Generate summary
        const summary = this.generateSummary(results);

        const session: EvaluationSession = {
            sessionId,
            timestamp: new Date().toISOString(),
            configuration: config,
            testCases,
            results,
            summary
        };

        // Generate reports
        this.logger.section('Generating Reports');

        for (const format of config.outputFormats) {
            if (format === 'json') {
                const outputPath = `${config.resultsDirectory}/evaluation_${sessionId}.json`;
                await this.jsonReporter.generateReport(session, outputPath);
            }
        }

        this.logger.section('✅ Evaluation Complete');
        this.logger.success(`Session ID: ${sessionId}`);
        this.logger.info(`Results directory: ${config.resultsDirectory}`);

        return session;
    }

    /**
     * Evaluate single test case
     */
    private async evaluateTestCase(
        testCase: TestCase,
        _config: EvaluationConfig
    ): Promise<EvaluationResult> {
        this.logger.info(`Evaluating: ${testCase.id}`);

        // Step 1: Generate Ground Truth
        this.logger.subsection('1. Generating Ground Truth');
        const scanResults = await this.scannerManager.runAllScanners(testCase.terraformCode);
        const groundTruth = this.consensusBuilder.buildGroundTruth(testCase.id, scanResults.results);

        this.logger.info(`Ground truth: ${groundTruth.totalConsensus} consensus issues`);

        // NOTE: This class is DEPRECATED for the new workflow.
        // Use SingleScanner instead:
        //   npm run evaluate -- scan <file.tf> -o results.json
        //
        // The new workflow:
        // 1. Generate code with Windsurf+MCP → realtime.tf
        // 2. Generate code, scan with post-hoc-service, fix → posthoc.tf  
        // 3. Scan each: npm run evaluate -- scan realtime.tf -o a.json
        // 4. Compare the weightedScore in the JSON files

        return {
            testCase,
            groundTruth,
            realTime: undefined,
            postHoc: undefined,
            comparison: undefined
        };
    }

    /**
     * Generate evaluation summary
     */
    private generateSummary(results: EvaluationResult[]): EvaluationSummary {
        const totalTestCases = results.length;
        const totalRuns = results.length * 6; // 3 runs × 2 approaches
        const successRate = 1.0; // All simulated runs succeed

        let realTimeWins = 0;
        let postHocWins = 0;
        let ties = 0;

        let totalRealTimeScore = 0;
        let totalPostHocScore = 0;

        for (const result of results) {
            if (result.comparison) {
                if (result.comparison.winner === 'real_time') {
                    realTimeWins++;
                } else if (result.comparison.winner === 'post_hoc') {
                    postHocWins++;
                } else {
                    ties++;
                }

                totalRealTimeScore += result.comparison.realTime.overallScore;
                totalPostHocScore += result.comparison.postHoc.overallScore;
            }
        }

        const avgRealTimeScore = totalRealTimeScore / totalTestCases;
        const avgPostHocScore = totalPostHocScore / totalTestCases;

        const overallWinner: 'real_time' | 'post_hoc' | 'inconclusive' =
            realTimeWins > postHocWins ? 'real_time' :
                postHocWins > realTimeWins ? 'post_hoc' :
                    'inconclusive';

        const confidenceLevel: 'low' | 'medium' | 'high' =
            totalTestCases < 5 ? 'low' :
                totalTestCases < 15 ? 'medium' :
                    'high';

        const recommendations: string[] = [];

        if (overallWinner === 'real_time') {
            recommendations.push('Real-time approach shows better performance');
            recommendations.push('Consider implementing MCP-based security feedback');
        } else if (overallWinner === 'post_hoc') {
            recommendations.push('Post-hoc approach shows better performance');
            recommendations.push('Current tooling may be sufficient');
        }

        return {
            totalTestCases,
            totalRuns,
            successRate,
            realTimeWins,
            postHocWins,
            ties,
            avgRealTimeScore,
            avgPostHocScore,
            overallWinner,
            confidenceLevel,
            recommendations
        };
    }

    /**
     * Discover and run evaluation from directory
     */
    async runEvaluationFromDirectory(directory: string, config: EvaluationConfig): Promise<EvaluationSession> {
        this.logger.info(`Discovering test cases in: ${directory}`);

        const discovered = discoverTestCases(directory);

        if (discovered.length === 0) {
            throw new Error('No test cases found');
        }

        this.logger.success(`Found ${discovered.length} test cases`);

        // Convert discovered test cases to TestCase objects
        const testCases: TestCase[] = discovered.map(d => ({
            id: d.id,
            name: d.name,
            complexity: d.complexity || 'simple',
            description: `Test case from ${d.directory}`,
            terraformCode: d.files.map(f => readTerraformFile(f)).join('\n\n')
        }));

        return this.runEvaluation(config, testCases);
    }
}
