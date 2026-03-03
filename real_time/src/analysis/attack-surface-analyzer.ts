/**
 * Attack Surface Analyzer
 * Analyzes potential attack paths in infrastructure
 */

import { TerraformParser } from '../parser/terraform-parser.js';
import {
    AttackPath,
    AttackSurfaceAnalysis,
    ResourceDependency,
    TerraformResource
} from '../types.js';

export class AttackSurfaceAnalyzer {
    private parser: TerraformParser;

    constructor() {
        this.parser = new TerraformParser();
    }

    /**
     * Analyze attack surface of infrastructure
     */
    async analyze(code: string, cloudProvider: string = 'aws'): Promise<AttackSurfaceAnalysis> {
        const resources = this.parser.parseResources(code);
        const dependencies = this.parser.analyzeDependencies(resources);
        const publicResources = this.parser.getPublicResources(resources);

        // Find high-risk attack paths
        const attackPaths = this.findAttackPaths(resources, dependencies, publicResources);

        // Calculate risk score (0-100)
        const riskScore = this.calculateRiskScore(resources, publicResources, attackPaths);

        // Generate recommendations
        const recommendations = this.generateRecommendations(attackPaths, publicResources);

        return {
            total_resources: resources.length,
            public_resources: publicResources.length,
            high_risk_paths: attackPaths,
            risk_score: riskScore,
            recommendations,
        };
    }

    /**
     * Find potential attack paths
     */
    private findAttackPaths(
        resources: TerraformResource[],
        dependencies: ResourceDependency[],
        publicResources: TerraformResource[]
    ): AttackPath[] {
        const paths: AttackPath[] = [];

        // Pattern 1: Public resource → Database
        for (const publicRes of publicResources) {
            const publicId = `${publicRes.type}.${publicRes.name}`;

            // Find dependencies to databases
            const dbConnections = this.findPathsToSensitiveResources(
                publicId,
                dependencies,
                resources,
                ['aws_db_instance', 'aws_rds_cluster', 'aws_dynamodb_table']
            );

            for (const path of dbConnections) {
                paths.push({
                    id: `path-${paths.length + 1}`,
                    severity: 'CRITICAL',
                    path,
                    description: `Public resource ${publicId} has access to database`,
                    mitigation: 'Restrict database access to private subnets only',
                });
            }
        }

        // Pattern 2: Overly permissive IAM roles
        const iamRoles = resources.filter(r => r.type === 'aws_iam_role' || r.type === 'aws_iam_policy');
        for (const role of iamRoles) {
            const isWildcard = JSON.stringify(role.attributes).includes('"*"');
            if (isWildcard) {
                paths.push({
                    id: `path-${paths.length + 1}`,
                    severity: 'HIGH',
                    path: [`${role.type}.${role.name}`],
                    description: `IAM role/policy contains wildcard permissions`,
                    mitigation: 'Apply principle of least privilege, restrict to specific actions',
                });
            }
        }

        // Pattern 3: Public S3 bucket → Lambda with database access
        const lambdas = resources.filter(r => r.type === 'aws_lambda_function');
        for (const lambda of lambdas) {
            const lambdaId = `${lambda.type}.${lambda.name}`;

            // Check if Lambda has database access
            const hasDbAccess = dependencies.some(
                d => d.from === lambdaId &&
                    (d.to.includes('db_instance') || d.to.includes('rds'))
            );

            // Check if Lambda is triggered by public resource
            const hasPublicTrigger = dependencies.some(
                d => d.to === lambdaId &&
                    publicResources.some(pr => `${pr.type}.${pr.name}` === d.from)
            );

            if (hasDbAccess && hasPublicTrigger) {
                paths.push({
                    id: `path-${paths.length + 1}`,
                    severity: 'HIGH',
                    path: ['public_resource', lambdaId, 'database'],
                    description: 'Lambda with database access is exposed via public trigger',
                    mitigation: 'Add authentication layer before Lambda invocation',
                });
            }
        }

        // Pattern 4: Security group with 0.0.0.0/0 in INGRESS (not egress)
        const securityGroups = resources.filter(r => r.type === 'aws_security_group');
        for (const sg of securityGroups) {
            // Check specifically for ingress rules with 0.0.0.0/0
            let ingressRules = sg.attributes.ingress;
            if (!ingressRules) continue;

            // Normalize to array (parser returns single object if only one ingress block)
            if (!Array.isArray(ingressRules)) {
                ingressRules = [ingressRules];
            }

            const hasOpenIngress = ingressRules.some((rule: any) => {
                const cidrBlocks = rule.cidr_blocks;
                if (!cidrBlocks) return false;

                // cidr_blocks can be an array or a single value
                const blocks = Array.isArray(cidrBlocks) ? cidrBlocks : [cidrBlocks];
                return blocks.includes('0.0.0.0/0') || blocks.includes('::/0');
            });

            if (hasOpenIngress) {
                paths.push({
                    id: `path-${paths.length + 1}`,
                    severity: 'CRITICAL',
                    path: [`${sg.type}.${sg.name}`],
                    description: 'Security group allows INGRESS from 0.0.0.0/0 (entire internet)',
                    mitigation: 'Restrict ingress to specific IP ranges or security groups. Note: Egress to 0.0.0.0/0 is generally acceptable.',
                });
            }
        }

        return paths;
    }

    /**
     * Find paths from source to sensitive resource types
     */
    private findPathsToSensitiveResources(
        sourceId: string,
        dependencies: ResourceDependency[],
        resources: TerraformResource[],
        sensitiveTypes: string[]
    ): string[][] {
        const paths: string[][] = [];
        const visited = new Set<string>();

        const dfs = (currentId: string, path: string[]) => {
            if (visited.has(currentId)) return;
            visited.add(currentId);

            // Check if current is sensitive
            const resource = resources.find(r => `${r.type}.${r.name}` === currentId);
            if (resource && sensitiveTypes.includes(resource.type)) {
                paths.push([...path, currentId]);
                return;
            }

            // Continue DFS
            const outgoing = dependencies.filter(d => d.from === currentId);
            for (const dep of outgoing) {
                dfs(dep.to, [...path, currentId]);
            }
        };

        dfs(sourceId, []);
        return paths;
    }

    /**
     * Calculate overall risk score (0-100)
     */
    private calculateRiskScore(
        resources: TerraformResource[],
        publicResources: TerraformResource[],
        attackPaths: AttackPath[]
    ): number {
        let score = 0;

        // Base score from public exposure
        const publicRatio = resources.length > 0 ? publicResources.length / resources.length : 0;
        score += publicRatio * 30;

        // Critical attack paths
        const criticalPaths = attackPaths.filter(p => p.severity === 'CRITICAL');
        score += Math.min(criticalPaths.length * 15, 40);

        // High severity paths
        const highPaths = attackPaths.filter(p => p.severity === 'HIGH');
        score += Math.min(highPaths.length * 10, 30);

        return Math.min(Math.round(score), 100);
    }

    /**
     * Generate recommendations based on findings
     */
    private generateRecommendations(
        attackPaths: AttackPath[],
        publicResources: TerraformResource[]
    ): string[] {
        const recommendations: string[] = [];

        if (publicResources.length > 0) {
            recommendations.push(
                `Review ${publicResources.length} public-facing resource(s) - minimize public exposure`
            );
        }

        if (attackPaths.some(p => p.severity === 'CRITICAL')) {
            recommendations.push('Address critical attack paths immediately before deployment');
        }

        if (attackPaths.some(p => p.path.join('→').includes('db_instance'))) {
            recommendations.push('Ensure databases are in private subnets with no direct internet access');
        }

        const hasIamIssues = attackPaths.some(p => p.description.includes('IAM'));
        if (hasIamIssues) {
            recommendations.push('Review IAM policies and apply principle of least privilege');
        }

        const hasSgIssues = attackPaths.some(p => p.description.includes('Security group'));
        if (hasSgIssues) {
            recommendations.push('Restrict security group rules to minimum required access');
        }

        if (recommendations.length === 0) {
            recommendations.push('No major security concerns detected in attack surface analysis');
        }

        return recommendations;
    }

    /**
     * Check resource dependencies for security implications
     */
    async checkResourceDependencies(
        code: string,
        resourceName: string
    ): Promise<{
        resource: string;
        dependencies: string[];
        security_implications: string[];
    }> {
        const resources = this.parser.parseResources(code);
        const dependencies = this.parser.analyzeDependencies(resources);

        const resourceId = resources
            .filter(r => r.name === resourceName)
            .map(r => `${r.type}.${r.name}`)[0];

        if (!resourceId) {
            return {
                resource: resourceName,
                dependencies: [],
                security_implications: ['Resource not found'],
            };
        }

        // Find all dependencies
        const deps = dependencies
            .filter(d => d.from === resourceId || d.to === resourceId)
            .map(d => d.from === resourceId ? d.to : d.from);

        // Analyze security implications
        const implications: string[] = [];

        for (const dep of deps) {
            const depResource = resources.find(r => `${r.type}.${r.name}` === dep);
            if (!depResource) continue;

            // Check for sensitive connections
            if (depResource.type.includes('db') || depResource.type.includes('rds')) {
                implications.push(`Has access to database: ${dep}`);
            }

            if (depResource.type.includes('iam_role')) {
                implications.push(`Uses IAM role: ${dep} - verify permissions`);
            }

            const isPublic = this.parser.getPublicResources([depResource]).length > 0;
            if (isPublic) {
                implications.push(`Connected to public resource: ${dep}`);
            }
        }

        return {
            resource: resourceId,
            dependencies: deps,
            security_implications: implications.length > 0
                ? implications
                : ['No major security implications detected'],
        };
    }
}
