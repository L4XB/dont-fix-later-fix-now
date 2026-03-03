import { TerraformParser } from '../parser/terraform-parser.js';
import { SecurityIssue } from '../types.js';

/**
 * Azure Security Scanner
 * Detects security issues specific to Azure resources
 */
export class AzureSecurityScanner {
    private parser = new TerraformParser();

    async scan(code: string): Promise<SecurityIssue[]> {
        const issues: SecurityIssue[] = [];
        const resources = this.parser.parseResources(code);

        // Check Storage Accounts
        this.checkStorageAccounts(resources, issues);

        // Check Network Security Groups
        this.checkNetworkSecurityGroups(resources, issues);

        // Check Key Vault
        this.checkKeyVault(resources, issues);

        // Check SQL Databases
        this.checkSQLDatabases(resources, issues);

        // Check Virtual Machines
        this.checkVirtualMachines(resources, issues);

        return issues;
    }

    private checkStorageAccounts(resources: any[], issues: SecurityIssue[]): void {
        const storageAccounts = resources.filter(r => r.type === 'azurerm_storage_account');

        for (const storage of storageAccounts) {
            // Check HTTPS only
            if (storage.attributes.enable_https_traffic_only === false ||
                storage.attributes.enable_https_traffic_only === 'false') {
                issues.push({
                    id: `AZURE-STORAGE-HTTPS-${issues.length + 1}`,
                    severity: 'HIGH',
                    category: 'encryption',
                    title: 'Storage account allows non-HTTPS traffic',
                    description: 'Storage account should enforce HTTPS-only traffic for secure data transfer.',
                    resource: `${storage.type}.${storage.name}`,
                    line: storage.line_start,
                    remediation: {
                        description: 'Enable HTTPS-only traffic',
                        code_snippet: `enable_https_traffic_only = true`
                    },
                    scanner: 'tfsec'
                });
            }

            // Check public access
            if (!storage.attributes.public_network_access_enabled ||
                storage.attributes.public_network_access_enabled === 'true' ||
                storage.attributes.public_network_access_enabled === true) {
                issues.push({
                    id: `AZURE-STORAGE-PUBLIC-${issues.length + 1}`,
                    severity: 'MEDIUM',
                    category: 'networking',
                    title: 'Storage account allows public network access',
                    description: 'Consider disabling public access and using private endpoints.',
                    resource: `${storage.type}.${storage.name}`,
                    line: storage.line_start,
                    remediation: {
                        description: 'Disable public access or restrict to specific IPs',
                        code_snippet: `public_network_access_enabled = false\n# Or use network_rules to restrict access`
                    },
                    scanner: 'tfsec'
                });
            }

            // Check min TLS version
            const minTls = storage.attributes.min_tls_version;
            if (!minTls || minTls === 'TLS1_0' || minTls === 'TLS1_1') {
                issues.push({
                    id: `AZURE-STORAGE-TLS-${issues.length + 1}`,
                    severity: 'MEDIUM',
                    category: 'encryption',
                    title: 'Storage account uses outdated TLS version',
                    description: 'Use TLS 1.2 or higher for secure connections.',
                    resource: `${storage.type}.${storage.name}`,
                    line: storage.line_start,
                    remediation: {
                        description: 'Set minimum TLS version to 1.2',
                        code_snippet: `min_tls_version = "TLS1_2"`
                    },
                    scanner: 'tfsec'
                });
            }
        }
    }

    private checkNetworkSecurityGroups(resources: any[], issues: SecurityIssue[]): void {
        const nsgs = resources.filter(r => r.type === 'azurerm_network_security_group');

        for (const nsg of nsgs) {
            // Check for security rules
            const rules = resources.filter(r =>
                r.type === 'azurerm_network_security_rule' &&
                (r.attributes.network_security_group_name === nsg.name ||
                    r.attributes.resource_group_name === nsg.attributes.resource_group_name)
            );

            for (const rule of rules) {
                // Check for overly permissive rules
                if (rule.attributes.direction === 'Inbound' || rule.attributes.direction === 'inbound') {
                    const sourcePrefix = rule.attributes.source_address_prefix;

                    if (sourcePrefix === '*' || sourcePrefix === '0.0.0.0/0' || sourcePrefix === 'Internet') {
                        const destPort = rule.attributes.destination_port_range;

                        // SSH
                        if (destPort === '22' || destPort === '3389') {
                            issues.push({
                                id: `AZURE-NSG-SSH-${issues.length + 1}`,
                                severity: 'CRITICAL',
                                category: 'networking',
                                title: 'NSG allows SSH/RDP from internet',
                                description: `Security rule allows ${destPort === '22' ? 'SSH' : 'RDP'} access from the entire internet.`,
                                resource: `${rule.type}.${rule.name}`,
                                line: rule.line_start,
                                remediation: {
                                    description: 'Restrict to specific IP addresses',
                                    code_snippet: `source_address_prefix = "your.specific.ip/32"`
                                },
                                scanner: 'tfsec'
                            });
                        } else if (destPort === '*') {
                            issues.push({
                                id: `AZURE-NSG-ALL-${issues.length + 1}`,
                                severity: 'CRITICAL',
                                category: 'networking',
                                title: 'NSG allows all ports from internet',
                                description: 'Security rule allows all ports from the entire internet.',
                                resource: `${rule.type}.${rule.name}`,
                                line: rule.line_start,
                                remediation: {
                                    description: 'Specify exact ports and restrict source',
                                    code_snippet: `destination_port_range = "443"\nsource_address_prefix = "specific.ip/32"`
                                },
                                scanner: 'tfsec'
                            });
                        }
                    }
                }
            }
        }
    }

    private checkKeyVault(resources: any[], issues: SecurityIssue[]): void {
        const keyVaults = resources.filter(r => r.type === 'azurerm_key_vault');

        for (const kv of keyVaults) {
            // Check public access
            if (!kv.attributes.public_network_access_enabled ||
                kv.attributes.public_network_access_enabled === 'true' ||
                kv.attributes.public_network_access_enabled === true) {
                issues.push({
                    id: `AZURE-KV-PUBLIC-${issues.length + 1}`,
                    severity: 'HIGH',
                    category: 'networking',
                    title: 'Key Vault allows public network access',
                    description: 'Key Vault should use private endpoints for enhanced security.',
                    resource: `${kv.type}.${kv.name}`,
                    line: kv.line_start,
                    remediation: {
                        description: 'Disable public access and use private endpoints',
                        code_snippet: `public_network_access_enabled = false\n# Configure private endpoint separately`
                    },
                    scanner: 'tfsec'
                });
            }

            // Check soft delete
            if (kv.attributes.soft_delete_retention_days === undefined ||
                kv.attributes.soft_delete_retention_days < 7) {
                issues.push({
                    id: `AZURE-KV-SOFT-DELETE-${issues.length + 1}`,
                    severity: 'MEDIUM',
                    category: 'availability',
                    title: 'Key Vault soft delete not properly configured',
                    description: 'Enable soft delete with adequate retention for recovery.',
                    resource: `${kv.type}.${kv.name}`,
                    line: kv.line_start,
                    remediation: {
                        description: 'Enable soft delete with 90 days retention',
                        code_snippet: `soft_delete_retention_days = 90\npurge_protection_enabled = true`
                    },
                    scanner: 'tfsec'
                });
            }
        }
    }

    private checkSQLDatabases(resources: any[], issues: SecurityIssue[]): void {
        const sqlServers = resources.filter(r => r.type === 'azurerm_mssql_server');

        for (const sql of sqlServers) {
            // Check public access
            if (sql.attributes.public_network_access_enabled === true ||
                sql.attributes.public_network_access_enabled === 'true') {
                issues.push({
                    id: `AZURE-SQL-PUBLIC-${issues.length + 1}`,
                    severity: 'HIGH',
                    category: 'networking',
                    title: 'SQL Server allows public network access',
                    description: 'SQL Server should not be publicly accessible. Use private endpoints.',
                    resource: `${sql.type}.${sql.name}`,
                    line: sql.line_start,
                    remediation: {
                        description: 'Disable public access',
                        code_snippet: `public_network_access_enabled = false`
                    },
                    scanner: 'tfsec'
                });
            }

            // Check min TLS version
            const minTls = sql.attributes.minimum_tls_version;
            if (!minTls || minTls === '1.0' || minTls === '1.1') {
                issues.push({
                    id: `AZURE-SQL-TLS-${issues.length + 1}`,
                    severity: 'MEDIUM',
                    category: 'encryption',
                    title: 'SQL Server uses outdated TLS version',
                    description: 'Use TLS 1.2 or higher.',
                    resource: `${sql.type}.${sql.name}`,
                    line: sql.line_start,
                    remediation: {
                        description: 'Set minimum TLS version',
                        code_snippet: `minimum_tls_version = "1.2"`
                    },
                    scanner: 'tfsec'
                });
            }
        }
    }

    private checkVirtualMachines(resources: any[], issues: SecurityIssue[]): void {
        const vms = resources.filter(r =>
            r.type === 'azurerm_linux_virtual_machine' ||
            r.type === 'azurerm_windows_virtual_machine'
        );

        for (const vm of vms) {
            // Check encryption at host
            if (!vm.attributes.encryption_at_host_enabled) {
                issues.push({
                    id: `AZURE-VM-ENCRYPTION-${issues.length + 1}`,
                    severity: 'MEDIUM',
                    category: 'encryption',
                    title: 'VM does not have encryption at host enabled',
                    description: 'Enable encryption at host for additional security.',
                    resource: `${vm.type}.${vm.name}`,
                    line: vm.line_start,
                    remediation: {
                        description: 'Enable encryption at host',
                        code_snippet: `encryption_at_host_enabled = true`
                    },
                    scanner: 'tfsec'
                });
            }
        }
    }
}
