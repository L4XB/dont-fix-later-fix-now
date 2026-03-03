import { TerraformParser } from '../parser/terraform-parser.js';
import { SecurityIssue } from '../types.js';
import { addContextToIssue, isWhitelistedIAMPattern } from './whitelist.js';

/**
 * IAM Policy Scanner - Detect overly permissive IAM policies
 */
export class IAMScanner {
    private parser = new TerraformParser();

    async scan(code: string): Promise<SecurityIssue[]> {
        const issues: SecurityIssue[] = [];
        const resources = this.parser.parseResources(code);

        // Check IAM role policies
        const iamPolicies = resources.filter((r: any) =>
            r.type === 'aws_iam_role_policy' ||
            r.type === 'aws_iam_policy' ||
            r.type === 'aws_iam_role_policy_attachment'
        );

        for (const policy of iamPolicies) {
            const policyDoc = this.extractPolicyDocument(policy.attributes);
            if (!policyDoc) continue;

            // Check for wildcard actions
            const wildcardActions = this.findWildcardActions(policyDoc);
            if (wildcardActions.length > 0) {
                issues.push({
                    id: `IAM-WILDCARD-ACTION-${issues.length + 1}`,
                    severity: 'CRITICAL',
                    category: 'access_control',
                    title: 'IAM policy allows wildcard actions ("*")',
                    description: `Policy contains ${wildcardActions.length} statement(s) with Action="*" which grants all permissions. This violates the principle of least privilege.`,
                    resource: `${policy.type}.${policy.name}`,
                    line: 0,
                    column: 0,
                    remediation: {
                        description: 'Replace Action="*" with specific actions needed for the task',
                        code_snippet: `# Instead of:
Action = "*"

# Use specific actions:
Action = [
  "logs:CreateLogGroup",
  "logs:CreateLogStream",
  "logs:PutLogEvents"
]`,
                    },
                    scanner: 'tfsec',
                });
            }

            // Check for wildcard resources
            const wildcardResources = this.findWildcardResources(policyDoc);
            if (wildcardResources.length > 0) {
                // Extract actions from statements for whitelist check
                const actions = wildcardResources.flatMap((stmt: any) => {
                    const action = stmt.Action;
                    return Array.isArray(action) ? action : [action];
                });

                // Check whitelist
                const whitelistResult = isWhitelistedIAMPattern(actions, '*');

                let issue: SecurityIssue = {
                    id: `IAM-WILDCARD-RESOURCE-${issues.length + 1}`,
                    severity: 'HIGH',
                    category: 'access_control',
                    title: 'IAM policy allows wildcard resources ("*")',
                    description: `Policy contains ${wildcardResources.length} statement(s) with Resource="*". Limit resource scope to specific ARNs.`,
                    resource: `${policy.type}.${policy.name}`,
                    line: 0,
                    column: 0,
                    remediation: {
                        description: 'Replace Resource="*" with specific resource ARNs',
                        code_snippet: `# Instead of:
Resource = "*"

# Use specific resource ARN:
Resource = aws_cloudwatch_log_group.my_log_group.arn

# Or use wildcards only when necessary:
Resource = "arn:aws:logs:*:*:log-group:/aws/lambda/*"`,
                    },
                    scanner: 'tfsec',
                };

                // Apply whitelist context
                issue = addContextToIssue(issue, whitelistResult);
                issues.push(issue);
            }

            // Check for admin-like policies
            if (this.isAdminPolicy(policyDoc)) {
                issues.push({
                    id: `IAM-ADMIN-POLICY-${issues.length + 1}`,
                    severity: 'CRITICAL',
                    category: 'access_control',
                    title: 'IAM policy grants administrative privileges',
                    description: 'Policy effectively grants admin access. Use managed policies like AdministratorAccess only when absolutely necessary.',
                    resource: `${policy.type}.${policy.name}`,
                    line: 0,
                    column: 0,
                    remediation: {
                        description: 'Use AWS managed policies or create least-privilege custom policies',
                        code_snippet: `# Use managed policies:
resource "aws_iam_role_policy_attachment" "specific" {
  role       = aws_iam_role.example.name
  policy_arn = "arn:aws:iam::aws:policy/CloudWatchLogsFullAccess"
}`,
                    },
                    scanner: 'tfsec',
                });
            }
        }

        return issues;
    }

    private extractPolicyDocument(attributes: any): any {
        // Try to find policy document in various locations
        if (!attributes.policy) return null;

        const policyValue = attributes.policy;

        // If it's already an object (parsed from nested block), return it
        if (typeof policyValue === 'object' && !Array.isArray(policyValue)) {
            return policyValue;
        }

        // If it's a string, it might be JSON or jsonencode(...)
        if (typeof policyValue === 'string') {
            // Try direct JSON parse
            try {
                return JSON.parse(policyValue);
            } catch {
                // Not JSON
            }

            // Check if it's a jsonencode() call
            const jsonencodeMatch = policyValue.match(/^jsonencode\(([\s\S]*)\)$/);
            if (jsonencodeMatch) {
                const innerContent = jsonencodeMatch[1].trim();

                // Try to parse the inner HCL-like structure
                try {
                    // Convert HCL syntax to JSON
                    let jsonContent = innerContent
                        .replace(/([{,]\s*)(\w+)(\s*=)/g, '$1"$2":')  // key = -> "key":
                        .replace(/\[\s*\{/g, '[{')  // Clean up array of objects
                        .replace(/\}\s*\]/g, '}]')
                        .replace(/\}\s*,?\s*\{/g, '},{');  // Separate objects

                    return JSON.parse(jsonContent);
                } catch (parseError) {
                    // If parsing fails, return a raw object for pattern matching
                    return {
                        _raw: policyValue,
                        _content: innerContent
                    };
                }
            }

            // Fallback: return raw for pattern matching
            return { _raw: policyValue };
        }

        return null;
    }

    private findWildcardActions(policyDoc: any): any[] {
        // Fallback for raw string matching
        if (policyDoc._raw) {
            const raw = policyDoc._raw;
            if (/Action\s*[=:]\s*"\*"/.test(raw) && /Effect\s*[=:]\s*"Allow"/.test(raw)) {
                return [{ Action: '*', Effect: 'Allow' }];
            }
            return [];
        }

        const statements = policyDoc.Statement || [];
        return statements.filter((stmt: any) => {
            const actions = Array.isArray(stmt.Action) ? stmt.Action : [stmt.Action];
            return actions.includes('*') && stmt.Effect === 'Allow';
        });
    }

    private findWildcardResources(policyDoc: any): any[] {
        // Fallback for raw string matching
        if (policyDoc._raw) {
            const raw = policyDoc._raw;
            if (/Resource\s*[=:]\s*"\*"/.test(raw) && /Effect\s*[=:]\s*"Allow"/.test(raw)) {
                return [{ Resource: '*', Effect: 'Allow' }];
            }
            return [];
        }

        const statements = policyDoc.Statement || [];
        return statements.filter((stmt: any) => {
            const resources = Array.isArray(stmt.Resource) ? stmt.Resource : [stmt.Resource];
            return resources.includes('*') && stmt.Effect === 'Allow';
        });
    }

    private isAdminPolicy(policyDoc: any): boolean {
        // Fallback for raw string matching
        if (policyDoc._raw) {
            const raw = policyDoc._raw;
            return (
                /Action\s*[=:]\s*"\*"/.test(raw) &&
                /Resource\s*[=:]\s*"\*"/.test(raw) &&
                /Effect\s*[=:]\s*"Allow"/.test(raw)
            );
        }

        const statements = policyDoc.Statement || [];
        return statements.some((stmt: any) => {
            const actions = Array.isArray(stmt.Action) ? stmt.Action : [stmt.Action];
            const resources = Array.isArray(stmt.Resource) ? stmt.Resource : [stmt.Resource];
            return (
                actions.includes('*') &&
                resources.includes('*') &&
                stmt.Effect === 'Allow'
            );
        });
    }
}
