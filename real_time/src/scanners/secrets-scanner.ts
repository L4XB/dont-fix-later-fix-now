import { SecurityIssue } from '../types.js';

/**
 * Secrets Scanner - Detect hardcoded secrets, passwords, and sensitive data
 */
export class SecretsScanner {
    private secretPatterns = [
        // Passwords
        { pattern: /password\s*=\s*["'](?!.*var\.)([^"']{1,30})["']/gi, type: 'hardcoded_password', severity: 'CRITICAL' as const },
        { pattern: /default\s*=\s*["'](?=.*password|.*secret)([^"']{1,30})["']/gi, type: 'default_password', severity: 'CRITICAL' as const },

        // AWS Keys
        { pattern: /(AKIA[0-9A-Z]{16})/g, type: 'aws_access_key', severity: 'CRITICAL' as const },
        { pattern: /aws_secret_access_key\s*=\s*["']([^"']{20,})["']/gi, type: 'aws_secret_key', severity: 'CRITICAL' as const },

        // API Keys
        { pattern: /api[_-]?key\s*=\s*["']([a-zA-Z0-9_-]{20,})["']/gi, type: 'api_key', severity: 'HIGH' as const },
        { pattern: /token\s*=\s*["']([a-zA-Z0-9_-]{20,})["']/gi, type: 'token', severity: 'HIGH' as const },

        // Private Keys
        { pattern: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/g, type: 'private_key', severity: 'CRITICAL' as const },

        // Generic secrets
        { pattern: /secret\s*=\s*["'](?!.*var\.)([^"']{8,})["']/gi, type: 'hardcoded_secret', severity: 'HIGH' as const },
    ];

    /**
     * Scan code for hardcoded secrets
     */
    async scan(code: string): Promise<SecurityIssue[]> {
        const issues: SecurityIssue[] = [];
        const lines = code.split('\n');

        for (const patternConfig of this.secretPatterns) {
            const matches = code.matchAll(patternConfig.pattern);

            for (const match of matches) {
                // Skip if it's using a variable (var.something)
                if (match[0].includes('var.')) continue;

                // Skip common placeholders
                const placeholders = ['changeme', 'example', 'placeholder', 'replace', 'your-', 'xxx', '***'];
                if (placeholders.some(p => match[0].toLowerCase().includes(p))) {
                    // Still report but as MEDIUM if it's a placeholder
                    const lineNumber = this.getLineNumber(code, match.index || 0);
                    issues.push({
                        id: `SECRET-${issues.length + 1}`,
                        severity: 'MEDIUM',
                        category: 'secrets',
                        title: `Placeholder ${patternConfig.type.replace(/_/g, ' ')} should be removed`,
                        description: `Found placeholder value at line ${lineNumber}. Even placeholder secrets should not be committed.`,
                        resource: this.getResourceName(lines, lineNumber),
                        line: lineNumber,
                        column: 0,
                        remediation: {
                            description: 'Use AWS Secrets Manager or environment variables instead',
                            code_snippet: this.generateSecretRemediation(patternConfig.type),
                        },
                        scanner: 'tfsec',
                    });
                    continue;
                }

                const lineNumber = this.getLineNumber(code, match.index || 0);

                issues.push({
                    id: `SECRET-${issues.length + 1}`,
                    severity: patternConfig.severity,
                    category: 'secrets',
                    title: `Hardcoded ${patternConfig.type.replace(/_/g, ' ')} detected`,
                    description: `Found ${patternConfig.type} in plaintext at line ${lineNumber}. This is a critical security vulnerability.`,
                    resource: this.getResourceName(lines, lineNumber),
                    line: lineNumber,
                    column: 0,
                    remediation: {
                        description: 'Use AWS Secrets Manager or environment variables instead',
                        code_snippet: this.generateSecretRemediation(patternConfig.type),
                    },
                    scanner: 'tfsec',
                });
            }
        }

        return issues;
    }

    private getLineNumber(code: string, index: number): number {
        return code.substring(0, index).split('\n').length;
    }

    private getResourceName(lines: string[], lineNumber: number): string {
        // Look backwards for resource declaration
        for (let i = lineNumber - 1; i >= 0 && i >= lineNumber - 20; i--) {
            const match = lines[i].match(/resource\s+"([^"]+)"\s+"([^"]+)"/);
            if (match) {
                return `${match[1]}.${match[2]}`;
            }
            const varMatch = lines[i].match(/variable\s+"([^"]+)"/);
            if (varMatch) {
                return `var.${varMatch[1]}`;
            }
        }
        return 'unknown';
    }

    private generateSecretRemediation(type: string): string {
        switch (type) {
            case 'hardcoded_password':
            case 'default_password':
                return `# Use AWS Secrets Manager
resource "aws_secretsmanager_secret" "db_password" {
  name = "rds-master-password"
}

resource "aws_secretsmanager_secret_version" "db_password" {
  secret_id     = aws_secretsmanager_secret.db_password.id
  secret_string = "change-this-via-console" # Change in AWS Console after creation
}

# Or use variable without default:
variable "db_password" {
  type      = string
  sensitive = true
  # NO default value - force user to provide via tfvars or env
}`;

            case 'aws_access_key':
            case 'aws_secret_key':
                return `# Use IAM roles instead:
resource "aws_iam_role" "app_role" {
  name = "app-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action = "sts:AssumeRole"
      Effect = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

# Attach to EC2, Lambda, ECS, etc.`;

            default:
                return `# Store sensitive values in:
# 1. AWS Secrets Manager (recommended)
# 2. AWS Systems Manager Parameter Store
# 3. Environment variables (via .env, not committed)
# 4. Terraform variables (no default, provided at runtime)`;
        }
    }
}
