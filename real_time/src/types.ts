/**
 * Core types for Terraform Security MCP Server
 */

export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type ComplianceStandard = 'CIS_AWS' | 'CIS_AZURE' | 'CIS_GCP' | 'OWASP' | 'NIST' | 'PCI_DSS' | 'HIPAA' | 'SOC2' | 'GDPR';
export type ScannerType = 'tfsec' | 'checkov' | 'terrascan' | 'trivy' | 'kics';

/**
 * Security Issue detected in Terraform code
 */
export interface SecurityIssue {
    id: string;
    severity: Severity;
    resource: string;
    line?: number;
    column?: number;
    title: string;
    description: string;
    impact?: string;
    category?: string;
    remediation: Remediation;
    references?: string[];
    scanner: ScannerType;
}

/**
 * Remediation information with code fix
 */
export interface Remediation {
    description: string;
    code_snippet?: string;
    automated_fix?: boolean;
}

/**
 * Security scan result
 */
export interface ScanResult {
    status: 'clean' | 'issues_found' | 'error';
    summary: {
        total_issues: number;
        critical: number;
        high: number;
        medium: number;
        low: number;
    };
    issues: SecurityIssue[];
    scan_time_ms: number;
    scanners_used: ScannerType[];
    metrics?: ScanMetrics;
}

/**
 * Detailed scan metrics for evaluation
 */
export interface ScanMetrics {
    total_scan_time_ms: number;
    parse_time_ms: number;
    scanner_time_ms: number;
    parser_used: 'regex' | 'hcl2json' | 'mixed';
    resources_parsed: number;
    scanners_executed: number;
    issues_by_scanner: Record<string, number>;
    issues_by_severity: Record<Severity, number>;
    false_positives_filtered: number;
    timestamp: string;
}

/**
 * Aggregated results from multiple scan runs (for consistency evaluation)
 */
export interface MultiRunScanResult {
    total_runs: number;
    successful_runs: number;
    avg_time_ms: number;
    time_variance_ms: number;
    consistent_issues: SecurityIssue[]; // Found in all runs
    all_issues: SecurityIssue[]; // All issues across all runs
    final_result: ScanResult; // Last run result
    runs: ScanResult[]; // Individual run results
}

/**
 * Compliance check result
 */
export interface ComplianceResult {
    standard: ComplianceStandard;
    passed: number;
    failed: number;
    score: number;
    violations: SecurityIssue[];
    recommendations: string[];
}

/**
 * Security Contract - User-defined security requirements
 */
export interface SecurityContract {
    id: string;
    name: string;
    description?: string;
    created_at: Date;
    requirements: SecurityRequirement[];
}

/**
 * Individual security requirement in a contract
 */
export interface SecurityRequirement {
    category: 'encryption' | 'access_control' | 'logging' | 'networking' | 'monitoring' | 'backup';
    rule: string;
    severity: Severity;
    required: boolean;
    resources?: string[]; // Optional: apply only to specific resource types
}

/**
 * Contract validation result
 */
export interface ContractValidationResult {
    contract_id: string;
    status: 'compliant' | 'violations_found';
    violations: ContractViolation[];
    compliance_score: number;
}

/**
 * Violation of a security contract
 */
export interface ContractViolation {
    requirement: SecurityRequirement;
    resource: string;
    message: string;
    suggested_fix?: string;
}

/**
 * Resource in Terraform code
 */
export interface TerraformResource {
    type: string;
    name: string;
    attributes: Record<string, any>;
    line_start?: number;
    line_end?: number;
}

/**
 * Dependency between resources
 */
export interface ResourceDependency {
    from: string;
    to: string;
    type: 'implicit' | 'explicit';
    risk_level?: Severity;
}

/**
 * Attack surface analysis result
 */
export interface AttackSurfaceAnalysis {
    total_resources: number;
    public_resources: number;
    high_risk_paths: AttackPath[];
    risk_score: number;
    recommendations: string[];
}

/**
 * Potential attack path
 */
export interface AttackPath {
    id: string;
    severity: Severity;
    path: string[];
    description: string;
    mitigation: string;
}

/**
 * Best practice recommendation
 */
export interface BestPractice {
    category: string;
    title: string;
    description: string;
    resources_affected: string[];
    priority: 'low' | 'medium' | 'high';
}

/**
 * Tool input schemas
 */
export interface CheckSecurityInput {
    code: string;
    severity_filter?: Severity;
    resource_type?: string;
    scanners?: ScannerType[];
}

export interface GetRemediationInput {
    issue_code: string;
    original_code: string;
    resource_type?: string;
}

export interface ValidateComplianceInput {
    code: string;
    standard: ComplianceStandard;
}

export interface DefineContractInput {
    name: string;
    description?: string;
    requirements: SecurityRequirement[];
}

export interface ValidateAgainstContractInput {
    code: string;
    contract_id: string;
}

export interface AnalyzeAttackSurfaceInput {
    code: string;
    cloud_provider?: 'aws' | 'azure' | 'gcp';
}

export interface CheckDependenciesInput {
    code: string;
    resource_name: string;
}
