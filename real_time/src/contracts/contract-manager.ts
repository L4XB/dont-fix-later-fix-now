/**
 * Security Contract Manager
 * Manages user-defined security requirements
 */

import { randomUUID } from 'crypto';
import { TerraformParser } from '../parser/terraform-parser.js';
import {
    ContractValidationResult,
    ContractViolation,
    SecurityContract,
    SecurityRequirement,
} from '../types.js';

export class ContractManager {
    private contracts: Map<string, SecurityContract>;
    private parser: TerraformParser;

    constructor() {
        this.contracts = new Map();
        this.parser = new TerraformParser();
        this.initializeDefaultContracts();
    }

    /**
     * Initialize with common security contracts
     */
    private initializeDefaultContracts(): void {
        // Production-grade contract
        this.defineContract({
            name: 'production_grade',
            description: 'Standard security requirements for production workloads',
            requirements: [
                {
                    category: 'encryption',
                    rule: 'encryption_at_rest',
                    severity: 'CRITICAL',
                    required: true,
                    resources: ['aws_s3_bucket', 'aws_ebs_volume', 'aws_rds_cluster'],
                },
                {
                    category: 'encryption',
                    rule: 'encryption_in_transit',
                    severity: 'HIGH',
                    required: true,
                },
                {
                    category: 'access_control',
                    rule: 'no_public_access',
                    severity: 'CRITICAL',
                    required: true,
                },
                {
                    category: 'logging',
                    rule: 'enable_audit_logs',
                    severity: 'HIGH',
                    required: true,
                },
                {
                    category: 'monitoring',
                    rule: 'enable_cloudwatch',
                    severity: 'MEDIUM',
                    required: false,
                },
            ],
        });

        // CIS Compliance contract
        this.defineContract({
            name: 'cis_aws_foundations',
            description: 'CIS AWS Foundations Benchmark requirements',
            requirements: [
                {
                    category: 'access_control',
                    rule: 'mfa_required',
                    severity: 'HIGH',
                    required: true,
                },
                {
                    category: 'logging',
                    rule: 'cloudtrail_enabled',
                    severity: 'CRITICAL',
                    required: true,
                },
                {
                    category: 'monitoring',
                    rule: 'config_enabled',
                    severity: 'HIGH',
                    required: true,
                },
                {
                    category: 'networking',
                    rule: 'vpc_flow_logs',
                    severity: 'HIGH',
                    required: true,
                },
            ],
        });
    }

    /**
     * Define a new security contract
     */
    defineContract(input: {
        name: string;
        description?: string;
        requirements: SecurityRequirement[];
    }): string {
        const id = randomUUID();
        const contract: SecurityContract = {
            id,
            name: input.name,
            description: input.description,
            created_at: new Date(),
            requirements: input.requirements,
        };

        this.contracts.set(id, contract);
        return id;
    }

    /**
     * Get contract by ID or name
     */
    getContract(idOrName: string): SecurityContract | undefined {
        // Try by ID first
        let contract = this.contracts.get(idOrName);
        if (contract) return contract;

        // Try by name
        for (const c of this.contracts.values()) {
            if (c.name === idOrName) {
                return c;
            }
        }

        return undefined;
    }

    /**
     * List all contracts
     */
    listContracts(): SecurityContract[] {
        return Array.from(this.contracts.values());
    }

    /**
     * Validate Terraform code against a contract
     */
    async validateAgainstContract(
        code: string,
        contractId: string
    ): Promise<ContractValidationResult> {
        const contract = this.getContract(contractId);
        if (!contract) {
            throw new Error(`Contract not found: ${contractId}`);
        }

        const violations: ContractViolation[] = [];
        const resources = this.parser.parseResources(code);

        // Check each requirement
        for (const requirement of contract.requirements) {
            const violation = await this.checkRequirement(
                code,
                resources,
                requirement
            );
            if (violation) {
                violations.push(violation);
            }
        }

        // Calculate compliance score
        const totalRequired = contract.requirements.filter((r) => r.required).length;
        const violationsRequired = violations.filter(
            (v) => v.requirement.required
        ).length;
        const complianceScore = totalRequired > 0
            ? (totalRequired - violationsRequired) / totalRequired
            : 1.0;

        return {
            contract_id: contract.id,
            status: violations.length > 0 ? 'violations_found' : 'compliant',
            violations,
            compliance_score: complianceScore,
        };
    }

    /**
     * Check a single requirement
     */
    private async checkRequirement(
        code: string,
        resources: any[],
        requirement: SecurityRequirement
    ): Promise<ContractViolation | null> {
        const { category, rule, resources: targetResources } = requirement;

        // Filter resources if specific types are targeted
        const resourcesToCheck = targetResources
            ? resources.filter((r) => targetResources.includes(r.type))
            : resources;

        if (resourcesToCheck.length === 0 && targetResources) {
            // No relevant resources found
            return null;
        }

        // Check based on rule
        switch (category) {
            case 'encryption':
                return this.checkEncryption(code, resourcesToCheck, requirement);
            case 'access_control':
                return this.checkAccessControl(code, resourcesToCheck, requirement);
            case 'logging':
                return this.checkLogging(code, resourcesToCheck, requirement);
            case 'networking':
                return this.checkNetworking(code, resourcesToCheck, requirement);
            default:
                return null;
        }
    }

    /**
     * Check encryption requirements
     */
    private checkEncryption(
        code: string,
        resources: any[],
        requirement: SecurityRequirement
    ): ContractViolation | null {
        for (const resource of resources) {
            const hasEncryption =
                resource.attributes['encryption'] ||
                resource.attributes['encrypted'] === 'true' ||
                code.includes(`${resource.type}.${resource.name}`) &&
                code.includes('encryption');

            if (!hasEncryption) {
                return {
                    requirement,
                    resource: `${resource.type}.${resource.name}`,
                    message: `Encryption not enabled for ${resource.type}.${resource.name}`,
                    suggested_fix: this.generateEncryptionFix(resource.type),
                };
            }
        }
        return null;
    }

    /**
     * Check access control requirements
     */
    private checkAccessControl(
        code: string,
        resources: any[],
        requirement: SecurityRequirement
    ): ContractViolation | null {
        if (requirement.rule === 'no_public_access') {
            for (const resource of resources) {
                const isPublic =
                    resource.attributes['publicly_accessible'] === 'true' ||
                    resource.attributes['public'] === 'true';

                if (isPublic) {
                    return {
                        requirement,
                        resource: `${resource.type}.${resource.name}`,
                        message: `Public access enabled for ${resource.type}.${resource.name}`,
                        suggested_fix: 'Set publicly_accessible = false',
                    };
                }
            }
        }
        return null;
    }

    /**
     * Check logging requirements
     */
    private checkLogging(
        code: string,
        resources: any[],
        requirement: SecurityRequirement
    ): ContractViolation | null {
        if (requirement.rule === 'enable_audit_logs') {
            // Check if CloudTrail or similar logging is configured
            const hasLogging = code.includes('aws_cloudtrail') ||
                code.includes('azurerm_log_analytics') ||
                code.includes('google_logging');

            if (!hasLogging) {
                return {
                    requirement,
                    resource: 'global',
                    message: 'Audit logging not configured',
                    suggested_fix: 'Add CloudTrail or equivalent logging service',
                };
            }
        }
        return null;
    }

    /**
     * Check networking requirements
     */
    private checkNetworking(
        code: string,
        resources: any[],
        requirement: SecurityRequirement
    ): ContractViolation | null {
        if (requirement.rule === 'vpc_flow_logs') {
            const hasFlowLogs = code.includes('aws_flow_log');
            if (!hasFlowLogs) {
                return {
                    requirement,
                    resource: 'vpc',
                    message: 'VPC Flow Logs not enabled',
                    suggested_fix: 'Add aws_flow_log resource',
                };
            }
        }
        return null;
    }

    /**
     * Generate encryption fix suggestion
     */
    private generateEncryptionFix(resourceType: string): string {
        const fixes: Record<string, string> = {
            aws_s3_bucket: 'Add aws_s3_bucket_server_side_encryption_configuration',
            aws_ebs_volume: 'Set encrypted = true',
            aws_rds_cluster: 'Set storage_encrypted = true',
        };

        return fixes[resourceType] || 'Enable encryption for this resource';
    }
}
