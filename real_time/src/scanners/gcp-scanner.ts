import { TerraformParser } from '../parser/terraform-parser.js';
import { SecurityIssue } from '../types.js';

/**
 * GCP Security Scanner
 * Detects security issues specific to Google Cloud Platform resources
 */
export class GCPSecurityScanner {
    private parser = new TerraformParser();

    async scan(code: string): Promise<SecurityIssue[]> {
        const issues: SecurityIssue[] = [];
        const resources = this.parser.parseResources(code);

        // Check Storage Buckets
        this.checkStorageBuckets(resources, issues);

        // Check Firewall Rules
        this.checkFirewallRules(resources, issues);

        // Check Compute Instances
        this.checkComputeInstances(resources, issues);

        // Check SQL Databases
        this.checkSQLDatabases(resources, issues);

        // Check IAM
        this.checkIAM(resources, issues);

        return issues;
    }

    private checkStorageBuckets(resources: any[], issues: SecurityIssue[]): void {
        const buckets = resources.filter(r => r.type === 'google_storage_bucket');

        for (const bucket of buckets) {
            // Check uniform bucket-level access
            if (!bucket.attributes.uniform_bucket_level_access) {
                issues.push({
                    id: `GCP-STORAGE-UNIFORM-${issues.length + 1}`,
                    severity: 'MEDIUM',
                    category: 'access_control',
                    title: 'Storage bucket does not use uniform bucket-level access',
                    description: 'Uniform bucket-level access provides consistent access control.',
                    resource: `${bucket.type}.${bucket.name}`,
                    line: bucket.line_start,
                    remediation: {
                        description: 'Enable uniform bucket-level access',
                        code_snippet: `uniform_bucket_level_access {\n  enabled = true\n}`
                    },
                    scanner: 'tfsec'
                });
            }

            // Check public access prevention
            if (!bucket.attributes.public_access_prevention ||
                bucket.attributes.public_access_prevention === 'inherited') {
                issues.push({
                    id: `GCP-STORAGE-PUBLIC-${issues.length + 1}`,
                    severity: 'HIGH',
                    category: 'access_control',
                    title: 'Storage bucket does not prevent public access',
                    description: 'Explicitly prevent public access to storage buckets.',
                    resource: `${bucket.type}.${bucket.name}`,
                    line: bucket.line_start,
                    remediation: {
                        description: 'Set public access prevention to enforced',
                        code_snippet: `public_access_prevention = "enforced"`
                    },
                    scanner: 'tfsec'
                });
            }

            // Check versioning
            if (!bucket.attributes.versioning ||
                !bucket.attributes.versioning.enabled) {
                issues.push({
                    id: `GCP-STORAGE-VERSIONING-${issues.length + 1}`,
                    severity: 'MEDIUM',
                    category: 'availability',
                    title: 'Storage bucket does not have versioning enabled',
                    description: 'Enable versioning to protect against accidental deletion.',
                    resource: `${bucket.type}.${bucket.name}`,
                    line: bucket.line_start,
                    remediation: {
                        description: 'Enable versioning',
                        code_snippet: `versioning {\n  enabled = true\n}`
                    },
                    scanner: 'tfsec'
                });
            }
        }
    }

    private checkFirewallRules(resources: any[], issues: SecurityIssue[]): void {
        const firewallRules = resources.filter(r => r.type === 'google_compute_firewall');

        for (const rule of firewallRules) {
            const sourceRanges = rule.attributes.source_ranges;

            if (sourceRanges && (sourceRanges.includes('0.0.0.0/0') || sourceRanges.includes('::/0'))) {
                const allow = rule.attributes.allow;

                if (allow) {
                    const allowRules = Array.isArray(allow) ? allow : [allow];

                    for (const allowRule of allowRules) {
                        const ports = allowRule.ports || [];
                        const protocol = allowRule.protocol;

                        // Check for SSH
                        if (ports.includes('22')) {
                            issues.push({
                                id: `GCP-FIREWALL-SSH-${issues.length + 1}`,
                                severity: 'CRITICAL',
                                category: 'networking',
                                title: 'Firewall rule allows SSH from internet',
                                description: 'SSH access should be restricted to specific IP addresses.',
                                resource: `${rule.type}.${rule.name}`,
                                line: rule.line_start,
                                remediation: {
                                    description: 'Restrict source ranges',
                                    code_snippet: `source_ranges = ["your.specific.ip/32"]`
                                },
                                scanner: 'tfsec'
                            });
                        }

                        // Check for RDP
                        if (ports.includes('3389')) {
                            issues.push({
                                id: `GCP-FIREWALL-RDP-${issues.length + 1}`,
                                severity: 'CRITICAL',
                                category: 'networking',
                                title: 'Firewall rule allows RDP from internet',
                                description: 'RDP access should be restricted to specific IP addresses.',
                                resource: `${rule.type}.${rule.name}`,
                                line: rule.line_start,
                                remediation: {
                                    description: 'Restrict source ranges',
                                    code_snippet: `source_ranges = ["your.specific.ip/32"]`
                                },
                                scanner: 'tfsec'
                            });
                        }

                        // Check for database ports
                        const dbPorts = ['3306', '5432', '1433', '27017'];
                        for (const dbPort of dbPorts) {
                            if (ports.includes(dbPort)) {
                                issues.push({
                                    id: `GCP-FIREWALL-DB-${issues.length + 1}`,
                                    severity: 'HIGH',
                                    category: 'networking',
                                    title: `Firewall rule allows database port ${dbPort} from internet`,
                                    description: 'Database ports should not be accessible from the internet.',
                                    resource: `${rule.type}.${rule.name}`,
                                    line: rule.line_start,
                                    remediation: {
                                        description: 'Restrict to VPC internal traffic',
                                        code_snippet: `source_ranges = ["10.0.0.0/8"]`
                                    },
                                    scanner: 'tfsec'
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    private checkComputeInstances(resources: any[], issues: SecurityIssue[]): void {
        const instances = resources.filter(r => r.type === 'google_compute_instance');

        for (const instance of instances) {
            // Check shielded instance config
            if (!instance.attributes.shielded_instance_config) {
                issues.push({
                    id: `GCP-INSTANCE-SHIELDED-${issues.length + 1}`,
                    severity: 'MEDIUM',
                    category: 'security',
                    title: 'Compute instance does not use shielded VM features',
                    description: 'Shielded VMs provide verifiable integrity.',
                    resource: `${instance.type}.${instance.name}`,
                    line: instance.line_start,
                    remediation: {
                        description: 'Enable shielded VM features',
                        code_snippet: `shielded_instance_config {\n  enable_secure_boot = true\n  enable_vtpm = true\n  enable_integrity_monitoring = true\n}`
                    },
                    scanner: 'tfsec'
                });
            }

            // Check for public IP
            const networkInterfaces = instance.attributes.network_interface;
            if (networkInterfaces) {
                const interfaces = Array.isArray(networkInterfaces) ? networkInterfaces : [networkInterfaces];

                for (const iface of interfaces) {
                    if (iface.access_config) {
                        issues.push({
                            id: `GCP-INSTANCE-PUBLIC-IP-${issues.length + 1}`,
                            severity: 'MEDIUM',
                            category: 'networking',
                            title: 'Compute instance has public IP address',
                            description: 'Consider using Cloud NAT instead of public IPs for outbound traffic.',
                            resource: `${instance.type}.${instance.name}`,
                            line: instance.line_start,
                            remediation: {
                                description: 'Remove public IP and use Cloud NAT',
                                code_snippet: `# Remove access_config block\n# Configure Cloud NAT for outbound traffic`
                            },
                            scanner: 'tfsec'
                        });
                    }
                }
            }
        }
    }

    private checkSQLDatabases(resources: any[], issues: SecurityIssue[]): void {
        const sqlInstances = resources.filter(r => r.type === 'google_sql_database_instance');

        for (const instance of sqlInstances) {
            const settings = instance.attributes.settings;

            if (settings) {
                // Check backup configuration
                if (!settings.backup_configuration ||
                    !settings.backup_configuration.enabled) {
                    issues.push({
                        id: `GCP-SQL-BACKUP-${issues.length + 1}`,
                        severity: 'HIGH',
                        category: 'availability',
                        title: 'SQL instance does not have backups enabled',
                        description: 'Enable automated backups for data protection.',
                        resource: `${instance.type}.${instance.name}`,
                        line: instance.line_start,
                        remediation: {
                            description: 'Enable automated backups',
                            code_snippet: `settings {\n  backup_configuration {\n    enabled = true\n    start_time = "03:00"\n  }\n}`
                        },
                        scanner: 'tfsec'
                    });
                }

                // Check SSL
                if (!settings.ip_configuration ||
                    settings.ip_configuration.require_ssl !== true) {
                    issues.push({
                        id: `GCP-SQL-SSL-${issues.length + 1}`,
                        severity: 'HIGH',
                        category: 'encryption',
                        title: 'SQL instance does not require SSL',
                        description: 'Require SSL for all connections to the database.',
                        resource: `${instance.type}.${instance.name}`,
                        line: instance.line_start,
                        remediation: {
                            description: 'Require SSL connections',
                            code_snippet: `settings {\n  ip_configuration {\n    require_ssl = true\n  }\n}`
                        },
                        scanner: 'tfsec'
                    });
                }

                // Check public IP
                if (settings.ip_configuration &&
                    settings.ip_configuration.ipv4_enabled === true) {
                    issues.push({
                        id: `GCP-SQL-PUBLIC-IP-${issues.length + 1}`,
                        severity: 'HIGH',
                        category: 'networking',
                        title: 'SQL instance has public IP enabled',
                        description: 'Use private IP and VPC peering instead of public IP.',
                        resource: `${instance.type}.${instance.name}`,
                        line: instance.line_start,
                        remediation: {
                            description: 'Disable public IP',
                            code_snippet: `settings {\n  ip_configuration {\n    ipv4_enabled = false\n    private_network = google_compute_network.private_network.id\n  }\n}`
                        },
                        scanner: 'tfsec'
                    });
                }
            }
        }
    }

    private checkIAM(resources: any[], issues: SecurityIssue[]): void {
        const iamBindings = resources.filter(r =>
            r.type === 'google_project_iam_binding' ||
            r.type === 'google_project_iam_member'
        );

        for (const binding of iamBindings) {
            const role = binding.attributes.role;

            // Check for overly permissive roles
            if (role === 'roles/owner' || role === 'roles/editor') {
                issues.push({
                    id: `GCP-IAM-PERMISSIVE-${issues.length + 1}`,
                    severity: 'HIGH',
                    category: 'access_control',
                    title: 'Overly permissive IAM role assigned',
                    description: `Role ${role} grants broad permissions. Use more specific roles.`,
                    resource: `${binding.type}.${binding.name}`,
                    line: binding.line_start,
                    remediation: {
                        description: 'Use principle of least privilege',
                        code_snippet: `# Replace with specific roles like:\nrole = "roles/storage.objectViewer"\n# or create custom roles`
                    },
                    scanner: 'tfsec'
                });
            }
        }
    }
}
