import { TerraformParser } from '../parser/terraform-parser.js';
import { SecurityIssue } from '../types.js';

/**
 * Terraform Best Practices Scanner
 * Checks for Terraform-specific best practices and patterns
 */
export class TerraformBestPracticesScanner {
    private parser = new TerraformParser();

    async scan(code: string): Promise<SecurityIssue[]> {
        const issues: SecurityIssue[] = [];

        // Check for prevent_destroy lifecycle
        this.checkPreventDestroy(code, issues);

        // Check for sensitive outputs
        this.checkSensitiveOutputs(code, issues);

        // Check for variable validation
        this.checkVariableValidation(code, issues);

        // Check for default values in sensitive variables
        this.checkSensitiveVariableDefaults(code, issues);

        // Check for hardcoded values that should be variables
        this.checkHardcodedValues(code, issues);

        // Check for missing tags
        this.checkMissingTags(code, issues);

        // Check for count vs for_each
        this.checkCountUsage(code, issues);

        return issues;
    }

    private checkPreventDestroy(code: string, issues: SecurityIssue[]): void {
        const resources = this.parser.parseResources(code);

        // Critical resources that should have prevent_destroy
        const criticalTypes = [
            'aws_db_instance',
            'aws_dynamodb_table',
            'aws_s3_bucket',
            'azurerm_sql_database',
            'google_sql_database_instance'
        ];

        for (const resource of resources) {
            if (criticalTypes.includes(resource.type)) {
                const hasPreventDestroy = code.includes(`resource "${resource.type}" "${resource.name}"`) &&
                    code.includes('lifecycle') &&
                    code.includes('prevent_destroy');

                if (!hasPreventDestroy) {
                    issues.push({
                        id: `TF-PREVENT-DESTROY-${issues.length + 1}`,
                        severity: 'MEDIUM',
                        category: 'best_practices',
                        title: 'Critical resource missing prevent_destroy',
                        description: `${resource.type} should use lifecycle { prevent_destroy = true } to prevent accidental deletion in production.`,
                        resource: `${resource.type}.${resource.name}`,
                        line: resource.line_start,
                        remediation: {
                            description: 'Add prevent_destroy lifecycle rule',
                            code_snippet: `resource "${resource.type}" "${resource.name}" {
  # ... existing config ...
  
  lifecycle {
    prevent_destroy = true  # ✓ Prevent accidental deletion
  }
}`
                        },
                        scanner: 'tfsec'
                    });
                }
            }
        }
    }

    private checkSensitiveOutputs(code: string, issues: SecurityIssue[]): void {
        const outputRegex = /output\s+"([^"]+)"\s*\{([^}]+)\}/g;
        let match;

        while ((match = outputRegex.exec(code)) !== null) {
            const [fullMatch, outputName, outputContent] = match;
            const lineNumber = code.substring(0, match.index).split('\n').length;

            // Check if output contains sensitive keywords
            const sensitiveKeywords = ['password', 'secret', 'key', 'token', 'credential'];
            const isSensitiveName = sensitiveKeywords.some(kw =>
                outputName.toLowerCase().includes(kw)
            );

            if (isSensitiveName && !outputContent.includes('sensitive')) {
                issues.push({
                    id: `TF-SENSITIVE-OUTPUT-${issues.length + 1}`,
                    severity: 'HIGH',
                    category: 'best_practices',
                    title: 'Sensitive output not marked as sensitive',
                    description: `Output "${outputName}" appears to contain sensitive data but is not marked with sensitive = true. This will expose the value in terraform output.`,
                    resource: `output.${outputName}`,
                    line: lineNumber,
                    remediation: {
                        description: 'Mark output as sensitive',
                        code_snippet: `output "${outputName}" {
  value     = # ... value ...
  sensitive = true  # ✓ Hide sensitive data
}`
                    },
                    scanner: 'tfsec'
                });
            }
        }
    }

    private checkVariableValidation(code: string, issues: SecurityIssue[]): void {
        const variableRegex = /variable\s+"([^"]+)"\s*\{([^}]+)\}/g;
        let match;

        while ((match = variableRegex.exec(code)) !== null) {
            const [fullMatch, varName, varContent] = match;
            const lineNumber = code.substring(0, match.index).split('\n').length;

            // Check if variable has validation block
            const hasValidation = varContent.includes('validation');

            // Variables that should have validation
            const shouldValidate = varContent.includes('type') && (
                varContent.includes('string') ||
                varContent.includes('number') ||
                varName.includes('cidr') ||
                varName.includes('size') ||
                varName.includes('port')
            );

            if (shouldValidate && !hasValidation) {
                issues.push({
                    id: `TF-VAR-VALIDATION-${issues.length + 1}`,
                    severity: 'LOW',
                    category: 'best_practices',
                    title: 'Variable missing validation',
                    description: `Variable "${varName}" should include validation to ensure correct values are provided.`,
                    resource: `variable.${varName}`,
                    line: lineNumber,
                    remediation: {
                        description: 'Add validation block to variable',
                        code_snippet: `variable "${varName}" {
  # ... existing config ...
  
  validation {
    condition     = # Add your condition
    error_message = "The ${varName} value must be valid."
  }
}`
                    },
                    scanner: 'tfsec'
                });
            }
        }
    }

    private checkSensitiveVariableDefaults(code: string, issues: SecurityIssue[]): void {
        const variableRegex = /variable\s+"([^"]+)"\s*\{([^}]+)\}/g;
        let match;

        while ((match = variableRegex.exec(code)) !== null) {
            const [fullMatch, varName, varContent] = match;
            const lineNumber = code.substring(0, match.index).split('\n').length;

            const sensitiveKeywords = ['password', 'secret', 'key', 'token', 'credential', 'api_key'];
            const isSensitive = sensitiveKeywords.some(kw => varName.toLowerCase().includes(kw));

            if (isSensitive && varContent.includes('default')) {
                issues.push({
                    id: `TF-SENSITIVE-VAR-DEFAULT-${issues.length + 1}`,
                    severity: 'CRITICAL',
                    category: 'best_practices',
                    title: 'Sensitive variable has default value',
                    description: `Variable "${varName}" appears sensitive but has a default value. Sensitive variables should never have defaults - force users to provide them.`,
                    resource: `variable.${varName}`,
                    line: lineNumber,
                    remediation: {
                        description: 'Remove default value from sensitive variable',
                        code_snippet: `variable "${varName}" {
  description = "Sensitive value"
  type        = string
  sensitive   = true
  # NO default value - must be provided via tfvars or environment
}`
                    },
                    scanner: 'tfsec'
                });
            }
        }
    }

    private checkHardcodedValues(code: string, issues: SecurityIssue[]): void {
        const resources = this.parser.parseResources(code);

        for (const resource of resources) {
            // Check for hardcoded region
            if (resource.attributes.region &&
                typeof resource.attributes.region === 'string' &&
                !resource.attributes.region.includes('var.')) {

                issues.push({
                    id: `TF-HARDCODED-REGION-${issues.length + 1}`,
                    severity: 'LOW',
                    category: 'best_practices',
                    title: 'Hardcoded region in resource',
                    description: 'Region is hardcoded. Use a variable to make the code more reusable.',
                    resource: `${resource.type}.${resource.name}`,
                    line: resource.line_start,
                    remediation: {
                        description: 'Use variable for region',
                        code_snippet: `variable "region" {
  description = "AWS region"
  type        = string
  default     = "us-east-1"
}

# In provider:
provider "aws" {
  region = var.region
}`
                    },
                    scanner: 'tfsec'
                });
            }

            // Check for hardcoded AMI IDs
            if (resource.attributes.ami &&
                typeof resource.attributes.ami === 'string' &&
                resource.attributes.ami.startsWith('ami-') &&
                !resource.attributes.ami.includes('data.')) {

                issues.push({
                    id: `TF-HARDCODED-AMI-${issues.length + 1}`,
                    severity: 'LOW',
                    category: 'best_practices',
                    title: 'Hardcoded AMI ID',
                    description: 'AMI ID is hardcoded. Use data source to find the latest AMI dynamically.',
                    resource: `${resource.type}.${resource.name}`,
                    line: resource.line_start,
                    remediation: {
                        description: 'Use data source for AMI lookup',
                        code_snippet: `data "aws_ami" "latest" {
  most_recent = true
  owners      = ["amazon"]
  
  filter {
    name   = "name"
    values = ["amzn2-ami-hvm-*-x86_64-gp2"]
  }
}

resource "aws_instance" "example" {
  ami = data.aws_ami.latest.id  # ✓ Dynamic AMI
}`
                    },
                    scanner: 'tfsec'
                });
            }
        }
    }

    private checkMissingTags(code: string, issues: SecurityIssue[]): void {
        const resources = this.parser.parseResources(code);

        const taggableTypes = [
            'aws_instance',
            'aws_db_instance',
            'aws_s3_bucket',
            'aws_vpc',
            'aws_subnet',
            'aws_security_group',
            'aws_lb',
            'azurerm_resource_group',
            'google_compute_instance'
        ];

        for (const resource of resources) {
            if (taggableTypes.includes(resource.type)) {
                const hasTags = resource.attributes.tags || resource.attributes.labels;

                if (!hasTags) {
                    issues.push({
                        id: `TF-MISSING-TAGS-${issues.length + 1}`,
                        severity: 'LOW',
                        category: 'best_practices',
                        title: 'Resource missing tags',
                        description: 'Resource does not have tags. Tags are important for cost tracking, organization, and automation.',
                        resource: `${resource.type}.${resource.name}`,
                        line: resource.line_start,
                        remediation: {
                            description: 'Add tags to resource',
                            code_snippet: `resource "${resource.type}" "${resource.name}" {
  # ... existing config ...
  
  tags = {
    Name        = "${resource.name}"
    Environment = var.environment
    ManagedBy   = "Terraform"
    Project     = var.project_name
  }
}`
                        },
                        scanner: 'tfsec'
                    });
                }
            }
        }
    }

    private checkCountUsage(code: string, issues: SecurityIssue[]): void {
        const countRegex = /resource\s+"([^"]+)"\s+"([^"]+)"\s*\{[^}]*count\s*=/g;
        let match;

        while ((match = countRegex.exec(code)) !== null) {
            const [fullMatch, resourceType, resourceName] = match;
            const lineNumber = code.substring(0, match.index).split('\n').length;

            issues.push({
                id: `TF-COUNT-USAGE-${issues.length + 1}`,
                severity: 'LOW',
                category: 'best_practices',
                title: 'Consider using for_each instead of count',
                description: 'Using count makes resources addressable by index, which can cause issues when removing items. for_each is generally safer and more explicit.',
                resource: `${resourceType}.${resourceName}`,
                line: lineNumber,
                remediation: {
                    description: 'Replace count with for_each',
                    code_snippet: `# Instead of:
# count = length(var.items)

# Use for_each:
for_each = toset(var.items)

# Reference with:
# each.key or each.value`
                },
                scanner: 'tfsec'
            });
        }
    }
}
