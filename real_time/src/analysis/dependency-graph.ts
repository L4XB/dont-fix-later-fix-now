import { ResourceDependency, TerraformResource } from '../types.js';

export interface DependencyNode {
    id: string;
    type: string;
    name: string;
    resource: TerraformResource;
    dependencies: string[]; // IDs of resources this depends on
    dependents: string[]; // IDs of resources that depend on this
}

export interface DependencyGraph {
    nodes: Map<string, DependencyNode>;
    edges: ResourceDependency[];
}

export interface OrphanResource {
    resource: TerraformResource;
    reason: string;
}

/**
 * Dependency Graph Analyzer
 * Builds and analyzes resource dependency graphs
 */
export class DependencyGraphAnalyzer {
    /**
     * Build dependency graph from resources
     */
    buildGraph(resources: TerraformResource[]): DependencyGraph {
        const nodes = new Map<string, DependencyNode>();
        const edges: ResourceDependency[] = [];

        // Create nodes
        for (const resource of resources) {
            const id = `${resource.type}.${resource.name}`;
            nodes.set(id, {
                id,
                type: resource.type,
                name: resource.name,
                resource,
                dependencies: [],
                dependents: []
            });
        }

        // Find dependencies by analyzing attributes
        for (const resource of resources) {
            const fromId = `${resource.type}.${resource.name}`;
            const dependencies = this.extractDependencies(resource, resources);

            for (const dep of dependencies) {
                const toId = `${dep.type}.${dep.name}`;

                if (nodes.has(toId)) {
                    // Add edge
                    edges.push({
                        from: fromId,
                        to: toId,
                        type: 'implicit'
                    });

                    // Update node references
                    const fromNode = nodes.get(fromId)!;
                    const toNode = nodes.get(toId)!;

                    fromNode.dependencies.push(toId);
                    toNode.dependents.push(fromId);
                }
            }
        }

        return { nodes, edges };
    }

    /**
     * Extract dependencies from resource attributes
     */
    private extractDependencies(resource: TerraformResource, allResources: TerraformResource[]): TerraformResource[] {
        const dependencies: TerraformResource[] = [];
        const attributes = JSON.stringify(resource.attributes);

        for (const otherResource of allResources) {
            if (otherResource.type === resource.type && otherResource.name === resource.name) {
                continue; // Skip self
            }

            const refPattern = new RegExp(`${otherResource.type}\\.${otherResource.name}`, 'g');
            if (refPattern.test(attributes)) {
                dependencies.push(otherResource);
            }
        }

        return dependencies;
    }

    /**
     * Find orphaned resources (not connected to anything)
     */
    findOrphans(graph: DependencyGraph): OrphanResource[] {
        const orphans: OrphanResource[] = [];

        for (const [id, node] of graph.nodes) {
            // Resource with no dependencies and no dependents
            if (node.dependencies.length === 0 && node.dependents.length === 0) {
                // Check if it's a legitimate standalone resource
                if (this.shouldBeConnected(node.type)) {
                    orphans.push({
                        resource: node.resource,
                        reason: `${node.type} has no connections to other resources`
                    });
                }
            }

            // Specific orphan checks
            if (node.type === 'aws_security_group' && node.dependents.length === 0) {
                orphans.push({
                    resource: node.resource,
                    reason: 'Security group is not attached to any resource'
                });
            }

            if (node.type === 'aws_ebs_volume' && node.dependents.length === 0) {
                orphans.push({
                    resource: node.resource,
                    reason: 'EBS volume is not attached to any EC2 instance'
                });
            }

            if (node.type === 'aws_iam_role_policy' && node.dependencies.length === 0) {
                orphans.push({
                    resource: node.resource,
                    reason: 'IAM policy is not attached to any role'
                });
            }
        }

        return orphans;
    }

    /**
     * Check if resource type should be connected
     */
    private shouldBeConnected(type: string): boolean {
        const standaloneTypes = [
            'aws_vpc',
            'aws_s3_bucket',
            'aws_kms_key',
            'aws_iam_role',
            'aws_cloudwatch_log_group'
        ];

        return !standaloneTypes.includes(type);
    }

    /**
     * Find circular dependencies
     */
    findCircularDependencies(graph: DependencyGraph): string[][] {
        const cycles: string[][] = [];
        const visited = new Set<string>();
        const recursionStack = new Set<string>();

        const dfs = (nodeId: string, path: string[]): void => {
            visited.add(nodeId);
            recursionStack.add(nodeId);
            path.push(nodeId);

            const node = graph.nodes.get(nodeId);
            if (!node) return;

            for (const depId of node.dependencies) {
                if (!visited.has(depId)) {
                    dfs(depId, [...path]);
                } else if (recursionStack.has(depId)) {
                    // Found a cycle
                    const cycleStart = path.indexOf(depId);
                    if (cycleStart !== -1) {
                        cycles.push(path.slice(cycleStart));
                    }
                }
            }

            recursionStack.delete(nodeId);
        };

        for (const nodeId of graph.nodes.keys()) {
            if (!visited.has(nodeId)) {
                dfs(nodeId, []);
            }
        }

        return cycles;
    }

    /**
     * Calculate dependency depth (how many levels deep)
     */
    calculateDepth(graph: DependencyGraph, nodeId: string): number {
        const node = graph.nodes.get(nodeId);
        if (!node || node.dependencies.length === 0) {
            return 0;
        }

        let maxDepth = 0;
        for (const depId of node.dependencies) {
            const depth = this.calculateDepth(graph, depId);
            maxDepth = Math.max(maxDepth, depth + 1);
        }

        return maxDepth;
    }

    /**
     * Get critical path (longest dependency chain)
     */
    getCriticalPath(graph: DependencyGraph): string[] {
        let longestPath: string[] = [];
        let maxDepth = 0;

        for (const nodeId of graph.nodes.keys()) {
            const depth = this.calculateDepth(graph, nodeId);
            if (depth > maxDepth) {
                maxDepth = depth;
                longestPath = this.getPathToNode(graph, nodeId);
            }
        }

        return longestPath;
    }

    /**
     * Get full path to a node
     */
    private getPathToNode(graph: DependencyGraph, nodeId: string, visited = new Set<string>()): string[] {
        if (visited.has(nodeId)) {
            return []; // Avoid cycles
        }

        visited.add(nodeId);
        const node = graph.nodes.get(nodeId);
        if (!node || node.dependencies.length === 0) {
            return [nodeId];
        }

        let longestSubPath: string[] = [];
        for (const depId of node.dependencies) {
            const subPath = this.getPathToNode(graph, depId, new Set(visited));
            if (subPath.length > longestSubPath.length) {
                longestSubPath = subPath;
            }
        }

        return [...longestSubPath, nodeId];
    }

    /**
     * Find blast radius (what gets affected if this resource fails)
     */
    calculateBlastRadius(graph: DependencyGraph, nodeId: string): string[] {
        const affected = new Set<string>();
        const queue: string[] = [nodeId];

        while (queue.length > 0) {
            const current = queue.shift()!;
            if (affected.has(current)) continue;

            affected.add(current);
            const node = graph.nodes.get(current);
            if (node) {
                queue.push(...node.dependents);
            }
        }

        affected.delete(nodeId); // Remove the node itself
        return Array.from(affected);
    }

    /**
     * Generate Mermaid diagram
     */
    generateMermaidDiagram(graph: DependencyGraph): string {
        let diagram = 'graph TD\n';

        // Add nodes
        for (const [id, node] of graph.nodes) {
            const sanitizedId = id.replace(/[^a-zA-Z0-9]/g, '_');
            diagram += `  ${sanitizedId}["${node.type}<br/>${node.name}"]\n`;
        }

        diagram += '\n';

        // Add edges
        for (const edge of graph.edges) {
            const fromId = edge.from.replace(/[^a-zA-Z0-9]/g, '_');
            const toId = edge.to.replace(/[^a-zA-Z0-9]/g, '_');
            diagram += `  ${fromId} --> ${toId}\n`;
        }

        return diagram;
    }

    /**
     * Analyze graph and return insights
     */
    analyzeGraph(graph: DependencyGraph): {
        totalResources: number;
        totalDependencies: number;
        orphans: OrphanResource[];
        circles: string[][];
        criticalPath: string[];
        highRiskNodes: Array<{ id: string; blastRadius: number }>;
    } {
        const orphans = this.findOrphans(graph);
        const circles = this.findCircularDependencies(graph);
        const criticalPath = this.getCriticalPath(graph);

        // Find high-risk nodes (large blast radius)
        const highRiskNodes: Array<{ id: string; blastRadius: number }> = [];
        for (const nodeId of graph.nodes.keys()) {
            const blastRadius = this.calculateBlastRadius(graph, nodeId);
            if (blastRadius.length >= 3) {
                highRiskNodes.push({ id: nodeId, blastRadius: blastRadius.length });
            }
        }

        highRiskNodes.sort((a, b) => b.blastRadius - a.blastRadius);

        return {
            totalResources: graph.nodes.size,
            totalDependencies: graph.edges.length,
            orphans,
            circles,
            criticalPath,
            highRiskNodes: highRiskNodes.slice(0, 5) // Top 5
        };
    }
}
