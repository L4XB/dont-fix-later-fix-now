/**
 * Compliance Checker
 * Checks Terraform code against compliance standards
 */

import { ScannerManager } from '../scanners/scanner-manager.js';
import { ComplianceResult, ComplianceStandard, SecurityIssue } from '../types.js';

export class ComplianceChecker {
    private scannerManager: ScannerManager;

    constructor() {
        this.scannerManager = new ScannerManager();
    }

    /**
     * Check compliance against a standard
     */
    async check(code: string, standard: ComplianceStandard): Promise<ComplianceResult> {
        // Run security scan
        const scanResult = await this.scannerManager.scanAll(code);

        // Map issues to compliance violations based on standard
        const violations = this.mapToCompliance(scanResult.issues, standard);

        // Calculate compliance score
        const totalChecks = this.getTotalChecks(standard);
        const passed = totalChecks - violations.length;
        const score = totalChecks > 0 ? passed / totalChecks : 1.0;

        // Generate recommendations
        const recommendations = this.generateRecommendations(violations, standard);

        return {
            standard,
            passed,
            failed: violations.length,
            score,
            violations,
            recommendations,
        };
    }

    /**
     * Map security issues to compliance standard
     */
    private mapToCompliance(
        issues: SecurityIssue[],
        standard: ComplianceStandard
    ): SecurityIssue[] {
        // For MVP, return all high/critical issues as compliance violations
        // In production, map specific checks to compliance requirements

        const relevantIssues = issues.filter(
            issue => issue.severity === 'HIGH' || issue.severity === 'CRITICAL'
        );

        // Add compliance-specific context
        return relevantIssues.map(issue => ({
            ...issue,
            references: [
                ...(issue.references || []),
                this.getComplianceReference(standard, issue.id),
            ].filter(Boolean),
        }));
    }

    /**
     * Get total compliance checks for a standard
     */
    private getTotalChecks(standard: ComplianceStandard): number {
        const checksPerStandard: Record<ComplianceStandard, number> = {
            CIS_AWS: 50,
            CIS_AZURE: 45,
            CIS_GCP: 40,
            OWASP: 10,
            NIST: 100,
            PCI_DSS: 60,
            HIPAA: 70,
            SOC2: 80,
            GDPR: 40,
        };

        return checksPerStandard[standard] || 50;
    }

    /**
     * Get compliance reference URL
     */
    private getComplianceReference(
        standard: ComplianceStandard,
        issueId: string
    ): string {
        const baseUrls: Record<ComplianceStandard, string> = {
            CIS_AWS: 'https://www.cisecurity.org/benchmark/amazon_web_services',
            CIS_AZURE: 'https://www.cisecurity.org/benchmark/azure',
            CIS_GCP: 'https://www.cisecurity.org/benchmark/google_cloud_computing_platform',
            OWASP: 'https://owasp.org/www-project-top-10',
            NIST: 'https://www.nist.gov/cyberframework',
            PCI_DSS: 'https://www.pcisecuritystandards.org/document_library',
            HIPAA: 'https://www.hhs.gov/hipaa/for-professionals/security/index.html',
            SOC2: 'https://www.aicpa.org/interestareas/frc/assuranceadvisoryservices/socforserviceorganizations.html',
            GDPR: 'https://gdpr.eu',
        };

        return baseUrls[standard];
    }

    /**
     * Generate recommendations based on violations
     */
    private generateRecommendations(
        violations: SecurityIssue[],
        standard: ComplianceStandard
    ): string[] {
        const recommendations: string[] = [];

        if (violations.length === 0) {
            recommendations.push(`Code is compliant with ${standard} standards`);
            return recommendations;
        }

        // Group by severity
        const critical = violations.filter(v => v.severity === 'CRITICAL');
        const high = violations.filter(v => v.severity === 'HIGH');

        if (critical.length > 0) {
            recommendations.push(
                `Address ${critical.length} critical compliance violation(s) immediately`
            );
        }

        if (high.length > 0) {
            recommendations.push(
                `Resolve ${high.length} high-severity compliance issue(s) before deployment`
            );
        }

        // Standard-specific recommendations
        switch (standard) {
            case 'CIS_AWS':
                recommendations.push(
                    'Review CIS AWS Foundations Benchmark for complete compliance requirements'
                );
                recommendations.push(
                    'Enable AWS Config to continuously monitor compliance'
                );
                break;
            case 'OWASP':
                recommendations.push(
                    'Implement security testing in CI/CD pipeline'
                );
                break;
            case 'NIST':
                recommendations.push(
                    'Document security controls and maintain compliance evidence'
                );
                break;
        }

        return recommendations;
    }
}
