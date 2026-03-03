import { TerraformParser } from '../parser/terraform-parser.js';
import { SecurityIssue } from '../types.js';

/**
 * Security Group Scanner - Detect overly permissive security group rules
 */
export class SecurityGroupScanner {
    private parser = new TerraformParser();

    async scan(code: string): Promise<SecurityIssue[]> {
        const issues: SecurityIssue[] = [];
        const resources = this.parser.parseResources(code);

        // Check security groups
        const securityGroups = resources.filter((r: any) =>
            r.type === 'aws_security_group' ||
            r.type === 'azurerm_network_security_group' ||
            r.type === 'google_compute_firewall'
        );

        for (const sg of securityGroups) {
            // Check ingress rules for 0.0.0.0/0
            let ingressRules = sg.attributes.ingress;
            if (ingressRules) {
                // Normalize to array
                if (!Array.isArray(ingressRules)) {
                    ingressRules = [ingressRules];
                }

                for (const rule of ingressRules) {
                    const cidrBlocks = rule.cidr_blocks;
                    if (!cidrBlocks) continue;

                    const blocks = Array.isArray(cidrBlocks) ? cidrBlocks : [cidrBlocks];

                    if (blocks.includes('0.0.0.0/0') || blocks.includes('::/0')) {
                        const fromPort = rule.from_port;
                        const toPort = rule.to_port;
                        const protocol = rule.protocol;

                        // Determine severity based on port range
                        let severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' = 'CRITICAL';
                        let title = 'Security group allows unrestricted ingress from internet';

                        if (fromPort === 0 && toPort === 0) {
                            severity = 'CRITICAL';
                            title = 'Security group allows ALL traffic from internet (0.0.0.0/0)';
                        } else if (fromPort === 22 || toPort === 22) {
                            severity = 'CRITICAL';
                            title = 'Security group allows SSH (port 22) from internet';
                        } else if (fromPort === 3389 || toPort === 3389) {
                            severity = 'CRITICAL';
                            title = 'Security group allows RDP (port 3389) from internet';
                        } else if (fromPort === 3306 || toPort === 3306) {
                            severity = 'HIGH';
                            title = 'Security group allows MySQL (port 3306) from internet';
                        } else if (fromPort === 5432 || toPort === 5432) {
                            severity = 'HIGH';
                            title = 'Security group allows PostgreSQL (port 5432) from internet';
                        } else if ((fromPort === 0 || fromPort <= 80) && (toPort === 0 || toPort >= 80)) {
                            severity = 'MEDIUM';
                            title = 'Security group allows HTTP/HTTPS from internet';
                        }

                        issues.push({
                            id: `SG-OPEN-${issues.length + 1}`,
                            severity,
                            category: 'networking',
                            title,
                            description: `Ingress rule allows traffic from 0.0.0.0/0 on ${protocol}:${fromPort}-${toPort}. This exposes the resource to the entire internet.`,
                            resource: `${sg.type}.${sg.name}`,
                            line: sg.line_start,
                            column: 0,
                            remediation: {
                                description: 'Restrict source to specific IP ranges or security groups',
                                code_snippet: `# Instead of:
ingress {
  from_port   = ${fromPort}
  to_port     = ${toPort}
  protocol    = "${protocol}"
  cidr_blocks = ["0.0.0.0/0"]  # ❌ Too open
}

# Use specific IP ranges:
ingress {
  from_port   = ${fromPort}
  to_port     = ${toPort}
  protocol    = "${protocol}"
  cidr_blocks = ["10.0.0.0/16"]  # ✓ VPC only
}

# Or reference another security group:
ingress {
  from_port       = ${fromPort}
  to_port         = ${toPort}
  protocol        = "${protocol}"
  security_groups = [aws_security_group.alb.id]  # ✓ Specific source
}`,
                            },
                            scanner: 'tfsec',
                        });
                    }
                }
            }

            // Check for default "allow all" rules
            if (this.hasAllowAllRule(sg.attributes)) {
                issues.push({
                    id: `SG-ALLOW-ALL-${issues.length + 1}`,
                    severity: 'CRITICAL',
                    category: 'networking',
                    title: 'Security group has "allow all" rule',
                    description: 'Security group allows all protocols and ports. This is extremely dangerous and should never be used in production.',
                    resource: `${sg.type}.${sg.name}`,
                    line: sg.line_start,
                    column: 0,
                    remediation: {
                        description: 'Remove allow-all rules and specify only required ports and protocols',
                        code_snippet: `# Remove this:
ingress {
  from_port   = 0
  to_port     = 65535  # or 0
  protocol    = "-1"    # or "all"
  cidr_blocks = ["0.0.0.0/0"]
}

# Use specific rules:
ingress {
  from_port   = 443
  to_port     = 443
  protocol    = "tcp"
  cidr_blocks = ["10.0.0.0/16"]
}`,
                    },
                    scanner: 'tfsec',
                });
            }
        }

        return issues;
    }

    private hasAllowAllRule(attributes: any): boolean {
        let ingressRules = attributes.ingress;
        if (!ingressRules) return false;

        if (!Array.isArray(ingressRules)) {
            ingressRules = [ingressRules];
        }

        return ingressRules.some((rule: any) => {
            const fromPort = rule.from_port;
            const toPort = rule.to_port;
            const protocol = rule.protocol;
            const cidrBlocks = rule.cidr_blocks;

            if (!cidrBlocks) return false;
            const blocks = Array.isArray(cidrBlocks) ? cidrBlocks : [cidrBlocks];

            // Check for "allow all" patterns
            return (
                (fromPort === 0 && (toPort === 0 || toPort === 65535)) &&
                (protocol === '-1' || protocol === 'all') &&
                (blocks.includes('0.0.0.0/0') || blocks.includes('::/0'))
            );
        });
    }
}
