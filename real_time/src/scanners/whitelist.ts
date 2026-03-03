/**
 * Whitelist for acceptable security patterns
 * Reduces false positives by understanding context
 */

export interface WhitelistPattern {
    category: string;
    pattern: string | RegExp;
    acceptableActions?: string[];
    acceptableResources?: string | RegExp;
    reason: string;
    severity?: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
}

/**
 * IAM Wildcards that are acceptable in certain contexts
 */
export const ACCEPTABLE_IAM_WILDCARDS: WhitelistPattern[] = [
    {
        category: 'iam_wildcard_resource',
        pattern: /logs:(CreateLogGroup|CreateLogStream|PutLogEvents)/,
        acceptableActions: ['logs:CreateLogGroup', 'logs:CreateLogStream', 'logs:PutLogEvents', 'logs:DescribeLogGroups', 'logs:DescribeLogStreams'],
        acceptableResources: '*',
        reason: 'CloudWatch Logs APIs require Resource="*" because log groups are created dynamically',
        severity: 'LOW' // Downgrade from HIGH to LOW
    },
    {
        category: 'iam_wildcard_resource',
        pattern: /s3:ListAllMyBuckets/,
        acceptableActions: ['s3:ListAllMyBuckets', 's3:GetBucketLocation'],
        acceptableResources: '*',
        reason: 'S3 ListAllMyBuckets requires Resource="*" as it lists all buckets',
        severity: 'LOW'
    },
    {
        category: 'iam_wildcard_resource',
        pattern: /ec2:Describe/,
        acceptableActions: ['ec2:Describe*'],
        acceptableResources: '*',
        reason: 'EC2 Describe actions are read-only and often require Resource="*"',
        severity: 'LOW'
    },
    {
        category: 'iam_wildcard_resource',
        pattern: /iam:Get|iam:List/,
        acceptableActions: ['iam:Get*', 'iam:List*'],
        acceptableResources: '*',
        reason: 'IAM Get/List actions are read-only and often require Resource="*"',
        severity: 'LOW'
    },
    {
        category: 'iam_wildcard_resource',
        pattern: /cloudwatch:PutMetricData/,
        acceptableActions: ['cloudwatch:PutMetricData'],
        acceptableResources: '*',
        reason: 'CloudWatch metrics can be created dynamically',
        severity: 'LOW'
    },
    {
        category: 'iam_wildcard_resource',
        pattern: /xray:PutTraceSegments|xray:PutTelemetryRecords/,
        acceptableActions: ['xray:PutTraceSegments', 'xray:PutTelemetryRecords'],
        acceptableResources: '*',
        reason: 'X-Ray tracing requires Resource="*"',
        severity: 'LOW'
    }
];

/**
 * Security Group rules that are acceptable
 */
export const ACCEPTABLE_SECURITY_GROUP_RULES: WhitelistPattern[] = [
    {
        category: 'security_group_ingress',
        pattern: '0.0.0.0/0',
        acceptableActions: ['80', '443'], // HTTP/HTTPS ports
        reason: 'Public web traffic (HTTP/HTTPS) is acceptable for public-facing load balancers',
        severity: 'MEDIUM' // Downgrade from CRITICAL to MEDIUM
    },
    {
        category: 'security_group_egress',
        pattern: '0.0.0.0/0',
        reason: 'Egress to 0.0.0.0/0 is generally acceptable as it allows outbound internet access',
        severity: 'LOW' // Not an issue
    }
];

/**
 * Resources that are expected to be public
 */
export const ACCEPTABLE_PUBLIC_RESOURCES: WhitelistPattern[] = [
    {
        category: 'public_resource',
        pattern: /aws_lb|aws_alb|aws_cloudfront/,
        reason: 'Load balancers and CDNs are designed to be public-facing',
        severity: 'LOW'
    },
    {
        category: 'public_resource',
        pattern: /aws_s3_bucket.*website/,
        reason: 'S3 static website hosting is designed to be public',
        severity: 'LOW'
    }
];

/**
 * Check if an IAM policy matches a whitelist pattern
 */
export function isWhitelistedIAMPattern(
    actions: string[],
    resource: string
): { whitelisted: boolean; pattern?: WhitelistPattern; downgradedSeverity?: string } {
    // Filter out undefined/null actions
    const validActions = actions.filter(a => a && typeof a === 'string');
    if (validActions.length === 0) return { whitelisted: false };

    for (const pattern of ACCEPTABLE_IAM_WILDCARDS) {
        // Check if actions match
        const actionsMatch = validActions.some(action => {
            if (pattern.acceptableActions) {
                return pattern.acceptableActions.some(acceptable => {
                    if (acceptable.includes('*')) {
                        const prefix = acceptable.replace('*', '');
                        return action.startsWith(prefix);
                    }
                    return action === acceptable;
                });
            }
            return false;
        });

        // Check if resource matches
        const resourceMatch =
            resource === '*' &&
            (pattern.acceptableResources === '*' ||
                (pattern.acceptableResources instanceof RegExp && pattern.acceptableResources.test(resource)));

        if (actionsMatch && resourceMatch) {
            return {
                whitelisted: true,
                pattern,
                downgradedSeverity: pattern.severity
            };
        }
    }

    return { whitelisted: false };
}

/**
 * Check if a security group rule is acceptable
 */
export function isWhitelistedSecurityGroupRule(
    cidr: string,
    port: number,
    type: 'ingress' | 'egress'
): { whitelisted: boolean; pattern?: WhitelistPattern; downgradedSeverity?: string } {
    for (const pattern of ACCEPTABLE_SECURITY_GROUP_RULES) {
        if (pattern.category === `security_group_${type}` && pattern.pattern === cidr) {
            // Check port if specified
            if (pattern.acceptableActions) {
                const portMatch = pattern.acceptableActions.includes(port.toString());
                if (portMatch || type === 'egress') {
                    return {
                        whitelisted: true,
                        pattern,
                        downgradedSeverity: pattern.severity
                    };
                }
            } else if (type === 'egress') {
                return {
                    whitelisted: true,
                    pattern,
                    downgradedSeverity: pattern.severity
                };
            }
        }
    }

    return { whitelisted: false };
}

/**
 * Check if a resource is expected to be public
 */
export function isWhitelistedPublicResource(
    resourceType: string,
    resourceName: string
): { whitelisted: boolean; pattern?: WhitelistPattern } {
    for (const pattern of ACCEPTABLE_PUBLIC_RESOURCES) {
        if (pattern.pattern instanceof RegExp) {
            if (pattern.pattern.test(resourceType) || pattern.pattern.test(resourceName)) {
                return {
                    whitelisted: true,
                    pattern
                };
            }
        }
    }

    return { whitelisted: false };
}

/**
 * Add context to a security issue based on whitelist
 */
export function addContextToIssue(
    issue: any,
    whitelistResult: { whitelisted: boolean; pattern?: WhitelistPattern; downgradedSeverity?: string }
): any {
    if (whitelistResult.whitelisted && whitelistResult.pattern) {
        return {
            ...issue,
            severity: whitelistResult.downgradedSeverity || issue.severity,
            description: `${issue.description}\n\nℹ️ Context: ${whitelistResult.pattern.reason}`,
            whitelisted: true
        };
    }
    return issue;
}
