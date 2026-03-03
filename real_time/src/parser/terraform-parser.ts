/**
 * Terraform HCL Parser
 * Parses Terraform code into structured resources
 * Uses HCL2JSON for better accuracy when available
 */

import { ResourceDependency, TerraformResource } from '../types.js';
import { HCLParser } from './hcl-parser.js';

export class TerraformParser {
    private hclParser: HCLParser;
    private useHclParser: boolean = true;
    public lastParseTimeMs: number = 0;
    public lastParserUsed: 'regex' | 'hcl2json' | 'mixed' = 'regex';

    constructor() {
        this.hclParser = new HCLParser();
    }

    /**
     * Parse Terraform code and extract resources (sync version using regex)
     */
    parseResources(code: string): TerraformResource[] {
        const startTime = Date.now();
        const resources = this.parseResourcesRegex(code);
        this.lastParseTimeMs = Date.now() - startTime;
        this.lastParserUsed = 'regex';
        return resources;
    }

    /**
     * Parse Terraform code with advanced HCL2JSON parser (async)
     * Falls back to regex if HCL parser fails
     */
    async parseResourcesAdvanced(code: string): Promise<TerraformResource[]> {
        const startTime = Date.now();
        let resources: TerraformResource[] = [];

        if (this.useHclParser) {
            try {
                // Try HCL2JSON parser first for better accuracy
                const parsed = await this.hclParser.parseComplete(code);
                resources = parsed.resources;
                this.lastParserUsed = 'hcl2json';
            } catch (error) {
                console.warn('HCL parser failed, falling back to regex:', error);
                resources = this.parseResourcesRegex(code);
                this.lastParserUsed = 'mixed';
            }
        } else {
            resources = this.parseResourcesRegex(code);
            this.lastParserUsed = 'regex';
        }

        this.lastParseTimeMs = Date.now() - startTime;
        return resources;
    }

    /**
     * Regex-based parser (internal)
     */
    private parseResourcesRegex(code: string): TerraformResource[] {
        const resources: TerraformResource[] = [];
        const resourceRegex = /resource\s+"([^"]+)"\s+"([^"]+)"\s*{/g;

        let match;
        while ((match = resourceRegex.exec(code)) !== null) {
            const [fullMatch, type, name] = match;
            const startLine = code.substring(0, match.index).split('\n').length;

            // Extract attributes (simplified)
            const attributes = this.extractAttributes(code, match.index);

            resources.push({
                type,
                name,
                attributes,
                line_start: startLine,
            });
        }

        return resources;
    }

    /**
     * Extract attributes from a resource block - PROPERLY handles nested blocks
     */
    private extractAttributes(code: string, startIndex: number): Record<string, any> {
        const attributes: Record<string, any> = {};

        // Find resource block content
        const blockContent = this.extractBlockContent(code, startIndex);
        if (!blockContent) return attributes;

        // Parse attributes and nested blocks
        this.parseBlockAttributes(blockContent, attributes);

        return attributes;
    }

    /**
     * Extract the content of a block (everything between { and matching })
     */
    private extractBlockContent(code: string, startIndex: number): string | null {
        let braceCount = 0;
        let startPos = -1;

        for (let i = startIndex; i < code.length; i++) {
            if (code[i] === '{') {
                if (braceCount === 0) startPos = i + 1;
                braceCount++;
            } else if (code[i] === '}') {
                braceCount--;
                if (braceCount === 0) {
                    return code.substring(startPos, i);
                }
            }
        }

        return null;
    }

    /**
     * Parse attributes from block content
     */
    private parseBlockAttributes(content: string, target: Record<string, any>): void {
        let i = 0;

        while (i < content.length) {
            // Skip whitespace and comments
            i = this.skipWhitespaceAndComments(content, i);
            if (i >= content.length) break;

            // Try to match an attribute or block
            const attrMatch = this.matchAttribute(content, i);
            if (attrMatch) {
                const { key, value, endPos } = attrMatch;
                target[key] = value;
                i = endPos;
                continue;
            }

            // Try to match a nested block (e.g., ingress { ... })
            const blockMatch = this.matchNestedBlock(content, i);
            if (blockMatch) {
                const { key, value, endPos } = blockMatch;
                // If key already exists, make it an array
                if (target[key]) {
                    if (!Array.isArray(target[key])) {
                        target[key] = [target[key]];
                    }
                    target[key].push(value);
                } else {
                    target[key] = value;
                }
                i = endPos;
                continue;
            }

            // Move forward if nothing matched
            i++;
        }
    }

    /**
     * Skip whitespace, newlines, and comments
     */
    private skipWhitespaceAndComments(content: string, pos: number): number {
        while (pos < content.length) {
            const char = content[pos];

            // Skip whitespace
            if (/\s/.test(char)) {
                pos++;
                continue;
            }

            // Skip line comments
            if (content.substring(pos, pos + 2) === '//') {
                pos = content.indexOf('\n', pos);
                if (pos === -1) return content.length;
                pos++;
                continue;
            }

            // Skip block comments
            if (content.substring(pos, pos + 2) === '/*') {
                pos = content.indexOf('*/', pos);
                if (pos === -1) return content.length;
                pos += 2;
                continue;
            }

            // Skip # comments
            if (char === '#') {
                pos = content.indexOf('\n', pos);
                if (pos === -1) return content.length;
                pos++;
                continue;
            }

            break;
        }

        return pos;
    }

    /**
     * Match a simple attribute (key = value)
     */
    private matchAttribute(content: string, pos: number): { key: string; value: any; endPos: number } | null {
        const remaining = content.substring(pos);

        // Match: identifier = value
        const match = remaining.match(/^(\w+)\s*=\s*/);
        if (!match) return null;

        const key = match[1];
        let valueStart = pos + match[0].length;

        // Extract the value
        const { value, endPos } = this.extractValue(content, valueStart);

        return { key, value, endPos };
    }

    /**
     * Extract a value (string, number, bool, function call, etc.)
     */
    private extractValue(content: string, pos: number): { value: any; endPos: number } {
        pos = this.skipWhitespaceAndComments(content, pos);

        // String with quotes
        if (content[pos] === '"') {
            return this.extractQuotedString(content, pos);
        }

        // Array [...]
        if (content[pos] === '[') {
            return this.extractArray(content, pos);
        }

        // Inline object {...}
        if (content[pos] === '{') {
            const blockContent = this.extractBlockContent(content, pos);
            if (blockContent) {
                const obj: Record<string, any> = {};
                this.parseBlockAttributes(blockContent, obj);
                return { value: obj, endPos: pos + blockContent.length + 2 };
            }
        }

        // Function call (e.g., jsonencode(...))
        const funcMatch = content.substring(pos).match(/^(\w+)\(/);
        if (funcMatch) {
            return this.extractFunctionCall(content, pos);
        }

        // Boolean or number or identifier
        const simpleMatch = content.substring(pos).match(/^(true|false|\d+\.?\d*|[\w.]+)/);
        if (simpleMatch) {
            let value: any = simpleMatch[1];
            if (value === 'true') value = true;
            else if (value === 'false') value = false;
            else if (/^\d+\.?\d*$/.test(value)) value = parseFloat(value);

            return { value, endPos: pos + simpleMatch[0].length };
        }

        return { value: null, endPos: pos };
    }

    /**
     * Extract quoted string
     */
    private extractQuotedString(content: string, pos: number): { value: string; endPos: number } {
        let i = pos + 1;
        let value = '';

        while (i < content.length) {
            if (content[i] === '\\' && i + 1 < content.length) {
                // Escape sequence
                value += content[i + 1];
                i += 2;
            } else if (content[i] === '"') {
                return { value, endPos: i + 1 };
            } else {
                value += content[i];
                i++;
            }
        }

        return { value, endPos: i };
    }

    /**
     * Extract array [...]
     */
    private extractArray(content: string, pos: number): { value: any[]; endPos: number } {
        const arr: any[] = [];
        let i = pos + 1;

        while (i < content.length) {
            i = this.skipWhitespaceAndComments(content, i);

            if (content[i] === ']') {
                return { value: arr, endPos: i + 1 };
            }

            if (content[i] === ',') {
                i++;
                continue;
            }

            const { value, endPos } = this.extractValue(content, i);
            arr.push(value);
            i = endPos;
        }

        return { value: arr, endPos: i };
    }

    /**
     * Extract function call like jsonencode(...)
     */
    private extractFunctionCall(content: string, pos: number): { value: string; endPos: number } {
        const funcMatch = content.substring(pos).match(/^(\w+)\(/);
        if (!funcMatch) return { value: '', endPos: pos };

        const funcName = funcMatch[1];
        let parenCount = 1;
        let i = pos + funcMatch[0].length;
        let funcContent = '';

        while (i < content.length && parenCount > 0) {
            if (content[i] === '(') parenCount++;
            else if (content[i] === ')') parenCount--;

            if (parenCount > 0) funcContent += content[i];
            i++;
        }

        // Return as a special object that can be parsed later
        return {
            value: `${funcName}(${funcContent})`,
            endPos: i
        };
    }

    /**
     * Match a nested block (e.g., ingress { ... })
     */
    private matchNestedBlock(content: string, pos: number): { key: string; value: any; endPos: number } | null {
        const remaining = content.substring(pos);

        // Match: identifier {
        const match = remaining.match(/^(\w+)\s*\{/);
        if (!match) return null;

        const key = match[1];
        const blockStart = pos + match[0].length - 1; // Position of {

        const blockContent = this.extractBlockContent(content, blockStart);
        if (!blockContent) return null;

        // Parse the nested block
        const nestedAttrs: Record<string, any> = {};
        this.parseBlockAttributes(blockContent, nestedAttrs);

        return {
            key,
            value: nestedAttrs,
            endPos: blockStart + blockContent.length + 2
        };
    }

    /**
     * Analyze dependencies between resources
     */
    analyzeDependencies(resources: TerraformResource[]): ResourceDependency[] {
        const dependencies: ResourceDependency[] = [];

        for (const resource of resources) {
            const resourceId = `${resource.type}.${resource.name}`;

            // Look for references to other resources in attributes
            for (const [key, value] of Object.entries(resource.attributes)) {
                if (typeof value === 'string') {
                    // Check for references like aws_vpc.main.id
                    const refRegex = /(\w+)\.(\w+)\.(\w+)/g;
                    let match;

                    while ((match = refRegex.exec(value)) !== null) {
                        const [, refType, refName] = match;
                        const referencedId = `${refType}.${refName}`;

                        // Check if this resource exists
                        const referencedResource = resources.find(
                            r => `${r.type}.${r.name}` === referencedId
                        );

                        if (referencedResource) {
                            dependencies.push({
                                from: resourceId,
                                to: referencedId,
                                type: 'explicit',
                            });
                        }
                    }
                }
            }
        }

        return dependencies;
    }

    /**
     * Extract specific resource type from code
     */
    extractResourceType(code: string, resourceType: string): string[] {
        const regex = new RegExp(`resource\\s+"${resourceType}"\\s+"([^"]+)"\\s*{`, 'g');
        const matches: string[] = [];

        let match;
        while ((match = regex.exec(code)) !== null) {
            matches.push(match[1]);
        }

        return matches;
    }

    /**
     * Check if code contains a specific resource configuration
     */
    hasConfiguration(code: string, resourceType: string, attribute: string): boolean {
        const resources = this.parseResources(code);

        for (const resource of resources) {
            if (resource.type === resourceType && resource.attributes[attribute]) {
                return true;
            }
        }

        return false;
    }

    /**
     * Get public-facing resources
     */
    getPublicResources(resources: TerraformResource[]): TerraformResource[] {
        const publicResources: TerraformResource[] = [];

        for (const resource of resources) {
            // Check for public access indicators
            let isPublic =
                resource.attributes['publicly_accessible'] === true ||
                resource.attributes['publicly_accessible'] === 'true' ||
                resource.attributes['public'] === true ||
                resource.attributes['public'] === 'true' ||
                resource.type.includes('public');

            // Check security groups for 0.0.0.0/0 in ingress rules
            if (resource.type === 'aws_security_group' && resource.attributes['ingress']) {
                let ingressRules = resource.attributes['ingress'];
                // Normalize to array
                if (!Array.isArray(ingressRules)) {
                    ingressRules = [ingressRules];
                }

                const hasOpenIngress = ingressRules.some((rule: any) => {
                    const cidrBlocks = rule.cidr_blocks;
                    if (!cidrBlocks) return false;
                    const blocks = Array.isArray(cidrBlocks) ? cidrBlocks : [cidrBlocks];
                    return blocks.includes('0.0.0.0/0') || blocks.includes('::/0');
                });

                if (hasOpenIngress) {
                    isPublic = true;
                }
            }

            if (isPublic) {
                publicResources.push(resource);
            }
        }

        return publicResources;
    }

    /**
     * Validate basic Terraform syntax
     */
    validateSyntax(code: string): { valid: boolean; errors: string[] } {
        const errors: string[] = [];

        // Check balanced braces
        let braceCount = 0;
        for (const char of code) {
            if (char === '{') braceCount++;
            if (char === '}') braceCount--;
            if (braceCount < 0) {
                errors.push('Unbalanced braces: extra closing brace');
                break;
            }
        }
        if (braceCount > 0) {
            errors.push('Unbalanced braces: missing closing brace');
        }

        // Check for required blocks
        if (!code.includes('resource') && !code.includes('data') && !code.includes('module')) {
            errors.push('No Terraform resources, data sources, or modules found');
        }

        return {
            valid: errors.length === 0,
            errors,
        };
    }
}
