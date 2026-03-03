/**
 * Report Generator
 * Creates LLM-friendly reports from scan results
 */

import { LLMReport, ScanResult } from './types/index.js';

export class ReportGenerator {

    /**
     * Generate markdown report for LLM
     */
    generateMarkdown(scanResult: ScanResult, originalCode: string): LLMReport {
        const lines: string[] = [];

        lines.push('# Security Scan Report');
        lines.push('');
        lines.push(`**Scan Time:** ${scanResult.timestamp}`);
        lines.push(`**Scanners Used:** ${scanResult.scannersUsed.join(', ')}`);
        lines.push('');

        // Summary
        lines.push('## Summary');
        lines.push('');
        lines.push(`| Severity | Count |`);
        lines.push(`|----------|-------|`);
        lines.push(`| 🔴 CRITICAL | ${scanResult.summary.critical} |`);
        lines.push(`| 🟠 HIGH | ${scanResult.summary.high} |`);
        lines.push(`| 🟡 MEDIUM | ${scanResult.summary.medium} |`);
        lines.push(`| 🟢 LOW | ${scanResult.summary.low} |`);
        lines.push(`| **TOTAL** | **${scanResult.summary.total}** |`);
        lines.push('');

        if (scanResult.issues.length === 0) {
            lines.push('✅ **No security issues found!**');
        } else {
            // Issues by severity
            lines.push('## Issues Found');
            lines.push('');
            lines.push('Please fix the following security issues in the Terraform code:');
            lines.push('');

            let issueNum = 1;
            for (const issue of scanResult.issues) {
                lines.push(`### ${issueNum}. [${issue.severity}] ${issue.title}`);
                lines.push('');
                lines.push(`- **Resource:** \`${issue.resource}\``);
                if (issue.line) {
                    lines.push(`- **Line:** ${issue.line}`);
                }
                lines.push(`- **Scanner:** ${issue.scanner}`);
                lines.push(`- **Description:** ${issue.description}`);
                if (issue.remediation) {
                    lines.push(`- **Remediation:** ${issue.remediation}`);
                }
                lines.push('');
                issueNum++;
            }

            // Original code reference
            lines.push('## Original Code');
            lines.push('');
            lines.push('```hcl');
            lines.push(originalCode);
            lines.push('```');
            lines.push('');

            // Instructions
            lines.push('## Instructions');
            lines.push('');
            lines.push('Please provide the fixed Terraform code that addresses all the security issues listed above.');
            lines.push('Focus on:');
            lines.push('1. Fixing all CRITICAL issues first');
            lines.push('2. Then fixing HIGH severity issues');
            lines.push('3. Apply security best practices');
            lines.push('');
        }

        return {
            timestamp: scanResult.timestamp,
            format: 'markdown',
            content: lines.join('\n'),
            issueCount: scanResult.issues.length
        };
    }

    /**
     * Generate JSON report
     */
    generateJSON(scanResult: ScanResult, originalCode: string): LLMReport {
        const report = {
            scan: {
                timestamp: scanResult.timestamp,
                scanners: scanResult.scannersUsed,
                scanTimeMs: scanResult.scanTimeMs
            },
            summary: scanResult.summary,
            issues: scanResult.issues.map(issue => ({
                severity: issue.severity,
                resource: issue.resource,
                title: issue.title,
                description: issue.description,
                remediation: issue.remediation,
                line: issue.line,
                scanner: issue.scanner
            })),
            originalCode,
            instructions: "Fix all security issues in the Terraform code. Return the complete fixed code."
        };

        return {
            timestamp: scanResult.timestamp,
            format: 'json',
            content: JSON.stringify(report, null, 2),
            issueCount: scanResult.issues.length
        };
    }

    /**
     * Generate compact plain text report
     */
    generatePlain(scanResult: ScanResult): LLMReport {
        const lines: string[] = [];

        lines.push(`SECURITY SCAN RESULTS (${scanResult.summary.total} issues)`);
        lines.push(`CRITICAL: ${scanResult.summary.critical} | HIGH: ${scanResult.summary.high} | MEDIUM: ${scanResult.summary.medium} | LOW: ${scanResult.summary.low}`);
        lines.push('');

        for (const issue of scanResult.issues) {
            lines.push(`[${issue.severity}] ${issue.resource}: ${issue.title}`);
            if (issue.remediation) {
                lines.push(`  → Fix: ${issue.remediation}`);
            }
        }

        return {
            timestamp: scanResult.timestamp,
            format: 'plain',
            content: lines.join('\n'),
            issueCount: scanResult.issues.length
        };
    }
}
