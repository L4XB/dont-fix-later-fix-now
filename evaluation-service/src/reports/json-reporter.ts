/**
 * JSON Reporter
 * Generates machine-readable JSON reports with full reproducibility metadata
 */

import { execSync } from 'child_process';
import { mkdirSync, writeFileSync } from 'fs';
import { dirname } from 'path';
import { EvaluationSession, ReproducibilityMetadata } from '../types/evaluation.js';
import { Logger } from '../utils/logger.js';

export class JSONReporter {
    private logger: Logger;

    constructor() {
        this.logger = new Logger('JSONReporter');
    }

    /**
     * Generate comprehensive JSON report
     */
    async generateReport(session: EvaluationSession, outputPath: string): Promise<void> {
        this.logger.info(`Generating JSON report: ${outputPath}`);

        // Ensure output directory exists
        mkdirSync(dirname(outputPath), { recursive: true });

        // Add reproducibility metadata
        const metadata = await this.generateReproducibilityMetadata(session);

        const report = {
            ...session,
            reproducibility: metadata
        };

        // Write to file with pretty formatting
        writeFileSync(outputPath, JSON.stringify(report, null, 2));

        this.logger.success(`JSON report saved: ${outputPath}`);
        this.logger.info(`Report size: ${(JSON.stringify(report).length / 1024).toFixed(2)} KB`);
    }

    /**
     * Generate reproducibility metadata
     */
    private async generateReproducibilityMetadata(
        session: EvaluationSession
    ): Promise<ReproducibilityMetadata> {
        // Get Node.js version
        const nodeVersion = process.version;

        // Get platform
        const platform = process.platform;

        // Get scanner versions
        const scannersVersions: Record<string, string> = {};

        for (const scanner of ['checkov', 'tfsec', 'trivy', 'terrascan', 'kics']) {
            try {
                const version = execSync(`${scanner} --version`, {
                    encoding: 'utf-8',
                    stdio: 'pipe'
                }).trim().split('\n')[0];
                scannersVersions[scanner] = version;
            } catch {
                scannersVersions[scanner] = 'not available';
            }
        }

        return {
            evaluationVersion: '1.0.0',
            timestamp: new Date().toISOString(),
            environment: {
                nodeVersion,
                platform,
                scannersVersions
            },
            configuration: session.configuration,
            datasetInfo: {
                testCases: session.testCases.length,
                sources: ['custom'],
                checksums: {} // TODO: Add file checksums if needed
            }
        };
    }

    /**
     * Generate summary-only JSON (lighter weight)
     */
    generateSummary(session: EvaluationSession, outputPath: string): void {
        this.logger.info(`Generating summary JSON: ${outputPath}`);

        mkdirSync(dirname(outputPath), { recursive: true });

        const summary = {
            sessionId: session.sessionId,
            timestamp: session.timestamp,
            configuration: session.configuration,
            summary: session.summary,
            testCasesCount: session.testCases.length,
            resultsCount: session.results.length
        };

        writeFileSync(outputPath, JSON.stringify(summary, null, 2));

        this.logger.success(`Summary JSON saved: ${outputPath}`);
    }
}
