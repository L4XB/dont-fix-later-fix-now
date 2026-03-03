/**
 * Scanner Manager
 * Coordinates all security scanners - same scanners as real_time
 */

import { ScanResult, ScannerType, SecurityIssue } from '../types/index.js';
import { BaseScanner } from './base-scanner.js';
import { CheckovScanner } from './checkov-scanner.js';
import { KICSScanner } from './kics-scanner.js';
import { TerrascanScanner } from './terrascan-scanner.js';
import { TfsecScanner } from './tfsec-scanner.js';
import { TrivyScanner } from './trivy-scanner.js';

export class ScannerManager {
    private scanners: Map<ScannerType, BaseScanner>;

    constructor() {
        this.scanners = new Map();
        this.scanners.set('tfsec', new TfsecScanner());
        this.scanners.set('checkov', new CheckovScanner());
        this.scanners.set('trivy', new TrivyScanner());
        this.scanners.set('terrascan', new TerrascanScanner());
        this.scanners.set('kics', new KICSScanner());
    }

    /**
     * Check which scanners are available
     */
    async checkAvailability(): Promise<Record<ScannerType, boolean>> {
        const status: Record<string, boolean> = {};

        for (const [type, scanner] of this.scanners) {
            status[type] = await scanner.isAvailable();
        }

        return status as Record<ScannerType, boolean>;
    }

    /**
     * Run all available scanners
     */
    async scanAll(code: string): Promise<ScanResult> {
        const startTime = Date.now();
        const allIssues: SecurityIssue[] = [];
        const scannersUsed: ScannerType[] = [];

        // Run scanners in parallel
        const scanPromises = Array.from(this.scanners.entries()).map(async ([type, scanner]) => {
            const available = await scanner.isAvailable();
            if (!available) {
                console.log(`⚠️  ${type} not available, skipping`);
                return [];
            }

            console.log(`🔍 Running ${type}...`);
            scannersUsed.push(type);

            try {
                const issues = await scanner.scan(code);
                console.log(`✅ ${type} found ${issues.length} issues`);
                return issues;
            } catch (error: any) {
                console.error(`❌ ${type} failed: ${error.message}`);
                return [];
            }
        });

        const results = await Promise.all(scanPromises);

        // Merge and deduplicate
        const seenIssues = new Set<string>();
        for (const issues of results) {
            for (const issue of issues) {
                const key = `${issue.resource}_${issue.title}_${issue.severity}`.toLowerCase();
                if (!seenIssues.has(key)) {
                    seenIssues.add(key);
                    allIssues.push(issue);
                }
            }
        }

        // Sort by severity
        const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
        allIssues.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

        return {
            timestamp: new Date().toISOString(),
            scanTimeMs: Date.now() - startTime,
            scannersUsed,
            issues: allIssues,
            summary: {
                total: allIssues.length,
                critical: allIssues.filter(i => i.severity === 'CRITICAL').length,
                high: allIssues.filter(i => i.severity === 'HIGH').length,
                medium: allIssues.filter(i => i.severity === 'MEDIUM').length,
                low: allIssues.filter(i => i.severity === 'LOW').length,
            }
        };
    }
}
