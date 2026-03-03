#!/usr/bin/env node

/**
 * Terraform Security MCP Server
 * Real-time security feedback for AI-powered infrastructure code generation
 */

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
    CallToolRequestSchema,
    ListResourcesRequestSchema,
    ListToolsRequestSchema,
    ReadResourceRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';

import { readFile, readdir } from 'fs/promises';
import { join } from 'path';

import { AttackSurfaceAnalyzer } from './analysis/attack-surface-analyzer.js';
import { DependencyGraphAnalyzer } from './analysis/dependency-graph.js';
import { ComplianceChecker } from './compliance/compliance-checker.js';
import { ContractManager } from './contracts/contract-manager.js';
import { TerraformParser } from './parser/terraform-parser.js';
import { ScannerManager } from './scanners/scanner-manager.js';

/**
 * Recursively find all .tf files in a directory
 */
async function findTerraformFiles(dir: string): Promise<string[]> {
    const files: string[] = [];
    const entries = await readdir(dir, { withFileTypes: true });

    for (const entry of entries) {
        const fullPath = join(dir, entry.name);

        if (entry.isDirectory()) {
            if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === '.terraform') {
                continue;
            }
            const subFiles = await findTerraformFiles(fullPath);
            files.push(...subFiles);
        } else if (entry.name.endsWith('.tf')) {
            files.push(fullPath);
        }
    }

    return files;
}

/**
 * Load all .tf files from a directory and concatenate them
 */
async function loadTerraformFromDirectory(directory: string): Promise<string> {
    const files = await findTerraformFiles(directory);

    if (files.length === 0) {
        throw new Error(`No .tf files found in ${directory}`);
    }

    const contents: string[] = [];
    for (const file of files) {
        const content = await readFile(file, 'utf-8');
        contents.push(`# File: ${file}\n${content}`);
    }

    return contents.join('\n\n');
}

// Initialize components
const scannerManager = new ScannerManager();
const contractManager = new ContractManager();
const attackSurfaceAnalyzer = new AttackSurfaceAnalyzer();
const dependencyGraphAnalyzer = new DependencyGraphAnalyzer();
const terraformParser = new TerraformParser();
const complianceChecker = new ComplianceChecker();

// Create MCP Server
const server = new Server(
    {
        name: 'terraform-security-server',
        version: '1.0.0',
    },
    {
        capabilities: {
            tools: {},
            resources: {},
        },
    }
);

/**
 * List available tools
 */
server.setRequestHandler(ListToolsRequestSchema, async () => {
    return {
        tools: [
            {
                name: 'check_terraform_security',
                description: 'Scan Terraform code for security vulnerabilities using multiple scanners (tfsec, checkov, trivy, terrascan, kics). Provide either code directly OR a directory path.',
                inputSchema: {
                    type: 'object',
                    properties: {
                        code: {
                            type: 'string',
                            description: 'Terraform code to analyze (use this OR directory)',
                        },
                        directory: {
                            type: 'string',
                            description: 'Path to directory containing .tf files (use this OR code)',
                        },
                        severity_filter: {
                            type: 'string',
                            enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
                            description: 'Minimum severity to report (default: MEDIUM)',
                        },
                        resource_type: {
                            type: 'string',
                            description: 'Optional: Specific resource type to check (e.g., aws_s3_bucket)',
                        },
                        scanners: {
                            type: 'array',
                            items: { type: 'string', enum: ['tfsec', 'checkov', 'trivy', 'terrascan', 'kics'] },
                            description: 'Scanners to use (default: all available)',
                        },
                    },
                },
            },
            {
                name: 'validate_resource',
                description: 'Validate a single Terraform resource for security issues',
                inputSchema: {
                    type: 'object',
                    properties: {
                        code: {
                            type: 'string',
                            description: 'Terraform resource code to validate',
                        },
                        resource_type: {
                            type: 'string',
                            description: 'Resource type (e.g., aws_s3_bucket)',
                        },
                    },
                    required: ['code', 'resource_type'],
                },
            },
            {
                name: 'get_remediation',
                description: 'Get specific remediation code for a security issue',
                inputSchema: {
                    type: 'object',
                    properties: {
                        issue_code: {
                            type: 'string',
                            description: 'Issue code from security check (e.g., AWS002)',
                        },
                        original_code: {
                            type: 'string',
                            description: 'The problematic code snippet',
                        },
                        resource_type: {
                            type: 'string',
                            description: 'Resource type being fixed',
                        },
                    },
                    required: ['issue_code', 'original_code'],
                },
            },
            {
                name: 'check_compliance',
                description: 'Check Terraform code against compliance standards',
                inputSchema: {
                    type: 'object',
                    properties: {
                        code: {
                            type: 'string',
                            description: 'Terraform code to check',
                        },
                        standard: {
                            type: 'string',
                            enum: ['CIS_AWS', 'CIS_AZURE', 'CIS_GCP', 'OWASP', 'NIST'],
                            description: 'Compliance standard to validate against',
                        },
                    },
                    required: ['code', 'standard'],
                },
            },
            {
                name: 'validate_best_practices',
                description: 'Check Terraform code against best practices',
                inputSchema: {
                    type: 'object',
                    properties: {
                        code: {
                            type: 'string',
                            description: 'Terraform code to check',
                        },
                    },
                    required: ['code'],
                },
            },
            {
                name: 'define_security_contract',
                description: 'Define a security contract with specific requirements',
                inputSchema: {
                    type: 'object',
                    properties: {
                        name: {
                            type: 'string',
                            description: 'Contract name',
                        },
                        description: {
                            type: 'string',
                            description: 'Contract description',
                        },
                        requirements: {
                            type: 'array',
                            items: {
                                type: 'object',
                                properties: {
                                    category: {
                                        type: 'string',
                                        enum: ['encryption', 'access_control', 'logging', 'networking', 'monitoring', 'backup'],
                                    },
                                    rule: { type: 'string' },
                                    severity: { type: 'string', enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] },
                                    required: { type: 'boolean' },
                                    resources: {
                                        type: 'array',
                                        items: { type: 'string' },
                                    },
                                },
                                required: ['category', 'rule', 'severity', 'required'],
                            },
                            description: 'Security requirements for this contract',
                        },
                    },
                    required: ['name', 'requirements'],
                },
            },
            {
                name: 'validate_against_contract',
                description: 'Validate Terraform code against a security contract',
                inputSchema: {
                    type: 'object',
                    properties: {
                        code: {
                            type: 'string',
                            description: 'Terraform code to validate',
                        },
                        contract_id: {
                            type: 'string',
                            description: 'Contract ID or name (e.g., "production_grade")',
                        },
                    },
                    required: ['code', 'contract_id'],
                },
            },
            {
                name: 'list_contracts',
                description: 'List all available security contracts',
                inputSchema: {
                    type: 'object',
                    properties: {},
                },
            },
            {
                name: 'analyze_attack_surface',
                description: 'Analyze attack surface and identify potential attack paths',
                inputSchema: {
                    type: 'object',
                    properties: {
                        code: {
                            type: 'string',
                            description: 'Terraform code to analyze',
                        },
                        cloud_provider: {
                            type: 'string',
                            enum: ['aws', 'azure', 'gcp'],
                            description: 'Cloud provider (default: aws)',
                        },
                    },
                    required: ['code'],
                },
            },
            {
                name: 'check_resource_dependencies',
                description: 'Check security implications of resource dependencies',
                inputSchema: {
                    type: 'object',
                    properties: {
                        code: {
                            type: 'string',
                            description: 'Terraform code containing the resource',
                        },
                        resource_name: {
                            type: 'string',
                            description: 'Name of the resource to analyze',
                        },
                    },
                    required: ['code', 'resource_name'],
                },
            },
            {
                name: 'get_scanner_status',
                description: 'Check which security scanners are available',
                inputSchema: {
                    type: 'object',
                    properties: {},
                },
            },
            {
                name: 'analyze_dependency_graph',
                description: 'Analyze resource dependencies and find orphans, circular dependencies, and blast radius',
                inputSchema: {
                    type: 'object',
                    properties: {
                        code: {
                            type: 'string',
                            description: 'Terraform code to analyze',
                        },
                    },
                    required: ['code'],
                },
            },
        ],
    };
});

/**
 * Handle tool calls
 */
server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: args } = request.params;

    if (!args) {
        throw new Error('Missing arguments');
    }

    try {
        switch (name) {
            case 'check_terraform_security': {
                // Get code from either direct input or directory
                let code: string;
                let filesScanned: string[] = [];

                if (args.directory) {
                    const files = await findTerraformFiles(args.directory as string);
                    filesScanned = files;
                    code = await loadTerraformFromDirectory(args.directory as string);
                } else if (args.code) {
                    code = args.code as string;
                } else {
                    throw new Error('Either "code" or "directory" must be provided');
                }

                const result = await scannerManager.scanAll(code, {
                    severityFilter: args.severity_filter as any,
                    scanners: args.scanners as any,
                });

                // Add files scanned info if directory was used
                const response = {
                    ...result,
                    ...(filesScanned.length > 0 && {
                        files_scanned: filesScanned,
                        files_count: filesScanned.length
                    })
                };

                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify(response, null, 2),
                        },
                    ],
                };
            }

            case 'validate_resource': {
                // Extract just the specific resource type
                const result = await scannerManager.scanAll(args.code as string, {
                    severityFilter: 'MEDIUM',
                });

                // Filter issues for this resource type
                const filteredIssues = result.issues.filter(
                    issue => issue.resource.includes(args.resource_type as string)
                );

                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify({
                                resource_type: args.resource_type as string,
                                issues: filteredIssues,
                                status: filteredIssues.length > 0 ? 'issues_found' : 'clean',
                            }, null, 2),
                        },
                    ],
                };
            }

            case 'get_remediation': {
                const remediation = await getRemediationSuggestion(
                    args.issue_code as string,
                    args.original_code as string,
                    args.resource_type as string
                );

                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify(remediation, null, 2),
                        },
                    ],
                };
            }

            case 'check_compliance': {
                const result = await complianceChecker.check(args.code as string, args.standard as any);

                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify(result, null, 2),
                        },
                    ],
                };
            }

            case 'validate_best_practices': {
                const practices = await validateBestPractices(args.code as string);

                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify(practices, null, 2),
                        },
                    ],
                };
            }

            case 'define_security_contract': {
                const contractId = contractManager.defineContract({
                    name: args.name as string,
                    description: args.description as string,
                    requirements: args.requirements as any,
                });

                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify({
                                contract_id: contractId,
                                message: `Security contract "${args.name as string}" created successfully`,
                            }, null, 2),
                        },
                    ],
                };
            }

            case 'validate_against_contract': {
                const result = await contractManager.validateAgainstContract(
                    args.code as string,
                    args.contract_id as string
                );

                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify(result, null, 2),
                        },
                    ],
                };
            }

            case 'list_contracts': {
                const contracts = contractManager.listContracts();

                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify({
                                contracts: contracts.map(c => ({
                                    id: c.id,
                                    name: c.name,
                                    description: c.description,
                                    requirements_count: c.requirements.length,
                                })),
                            }, null, 2),
                        },
                    ],
                };
            }

            case 'analyze_attack_surface': {
                const analysis = await attackSurfaceAnalyzer.analyze(
                    args.code as string,
                    (args.cloud_provider as string) || 'aws'
                );

                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify(analysis, null, 2),
                        },
                    ],
                };
            }

            case 'check_resource_dependencies': {
                const deps = await attackSurfaceAnalyzer.checkResourceDependencies(
                    args.code as string,
                    args.resource_name as string
                );

                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify(deps, null, 2),
                        },
                    ],
                };
            }

            case 'get_scanner_status': {
                const scanners = await scannerManager.getAvailableScanners();

                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify({
                                available_scanners: scanners,
                                total_available: scanners.length,
                            }, null, 2),
                        },
                    ],
                };
            }

            case 'analyze_dependency_graph': {
                const resources = terraformParser.parseResources(args.code as string);
                const graph = dependencyGraphAnalyzer.buildGraph(resources);
                const analysis = dependencyGraphAnalyzer.analyzeGraph(graph);

                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify({
                                total_resources: analysis.totalResources,
                                total_dependencies: analysis.totalDependencies,
                                orphaned_resources: analysis.orphans,
                                circular_dependencies: analysis.circles,
                                critical_path: analysis.criticalPath,
                                high_risk_nodes: analysis.highRiskNodes,
                                mermaid_diagram: dependencyGraphAnalyzer.generateMermaidDiagram(graph)
                            }, null, 2),
                        },
                    ],
                };
            }

            default:
                throw new Error(`Unknown tool: ${name}`);
        }
    } catch (error: any) {
        return {
            content: [
                {
                    type: 'text',
                    text: JSON.stringify({
                        error: error.message,
                        tool: name,
                    }, null, 2),
                },
            ],
            isError: true,
        };
    }
});

/**
 * List available resources
 */
server.setRequestHandler(ListResourcesRequestSchema, async () => {
    return {
        resources: [
            {
                uri: 'security://policies/owasp-top-10',
                name: 'OWASP Top 10 for IaC',
                description: 'OWASP Top 10 security risks for Infrastructure as Code',
                mimeType: 'application/json',
            },
            {
                uri: 'security://policies/cis-benchmarks',
                name: 'CIS Benchmarks',
                description: 'CIS Security Benchmarks for cloud providers',
                mimeType: 'application/json',
            },
            {
                uri: 'security://templates/aws-s3-secure',
                name: 'Secure S3 Bucket Template',
                description: 'Best practice template for secure S3 bucket configuration',
                mimeType: 'text/plain',
            },
            {
                uri: 'security://templates/aws-vpc-secure',
                name: 'Secure VPC Template',
                description: 'Best practice template for secure VPC configuration',
                mimeType: 'text/plain',
            },
        ],
    };
});

/**
 * Read resource content
 */
server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
    const uri = request.params.uri;

    if (uri === 'security://policies/owasp-top-10') {
        return {
            contents: [
                {
                    uri,
                    mimeType: 'application/json',
                    text: JSON.stringify({
                        title: 'OWASP Top 10 for IaC',
                        risks: [
                            'Insecure authentication and authorization',
                            'Sensitive data exposure',
                            'Insufficient logging and monitoring',
                            'Security misconfiguration',
                            'Insecure network configuration',
                            'Inadequate encryption',
                            'Overly permissive IAM policies',
                            'Missing security updates',
                            'Inadequate access controls',
                            'Lack of security testing',
                        ],
                    }, null, 2),
                },
            ],
        };
    }

    if (uri === 'security://templates/aws-s3-secure') {
        return {
            contents: [
                {
                    uri,
                    mimeType: 'text/plain',
                    text: `# Secure S3 Bucket Configuration

resource "aws_s3_bucket" "secure_bucket" {
  bucket = "my-secure-bucket"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "secure_bucket" {
  bucket = aws_s3_bucket.secure_bucket.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "secure_bucket" {
  bucket = aws_s3_bucket.secure_bucket.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "secure_bucket" {
  bucket = aws_s3_bucket.secure_bucket.id
  
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "secure_bucket" {
  bucket = aws_s3_bucket.secure_bucket.id

  target_bucket = aws_s3_bucket.log_bucket.id
  target_prefix = "log/"
}`,
                },
            ],
        };
    }

    throw new Error(`Resource not found: ${uri}`);
});

/**
 * Helper: Get remediation suggestion
 */
async function getRemediationSuggestion(
    issueCode: string,
    originalCode: string,
    resourceType?: string
): Promise<any> {
    const remediations: Record<string, any> = {
        AWS002: {
            title: 'S3 Bucket Encryption',
            fix: `resource "aws_s3_bucket_server_side_encryption_configuration" "example" {
  bucket = aws_s3_bucket.example.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}`,
            explanation: 'Add server-side encryption configuration for the S3 bucket',
        },
        AWS017: {
            title: 'S3 Bucket Public Access',
            fix: `resource "aws_s3_bucket_public_access_block" "example" {
  bucket = aws_s3_bucket.example.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}`,
            explanation: 'Block all public access to the S3 bucket',
        },
    };

    return remediations[issueCode] || {
        title: 'Generic Remediation',
        fix: 'Review security scanner documentation for specific fix',
        explanation: `No automated fix available for ${issueCode}`,
    };
}

/**
 * Helper: Validate best practices
 */
async function validateBestPractices(code: string): Promise<any> {
    const resources = terraformParser.parseResources(code);
    const practices = [];

    // Check for tags
    const untaggedResources = resources.filter(
        r => !r.attributes['tags'] && !r.attributes['tag']
    );
    if (untaggedResources.length > 0) {
        practices.push({
            category: 'Resource Management',
            title: 'Add tags to resources',
            description: `${untaggedResources.length} resources missing tags`,
            priority: 'medium',
            resources_affected: untaggedResources.map(r => `${r.type}.${r.name}`),
        });
    }

    // Check for lifecycle rules
    const hasLifecycle = code.includes('lifecycle');
    if (!hasLifecycle && resources.length > 5) {
        practices.push({
            category: 'Resource Management',
            title: 'Consider lifecycle rules',
            description: 'Add lifecycle rules to prevent accidental deletion',
            priority: 'low',
            resources_affected: ['all'],
        });
    }

    return {
        total_recommendations: practices.length,
        practices,
    };
}

/**
 * Start the server
 */
async function main() {
    const transport = new StdioServerTransport();
    await server.connect(transport);

    console.error('Terraform Security MCP Server running on stdio');
}

main().catch((error) => {
    console.error('Fatal error:', error);
    process.exit(1);
});
