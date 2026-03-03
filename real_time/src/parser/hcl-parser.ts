import { parse } from '@cdktf/hcl2json';
import { unlinkSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { TerraformResource } from '../types.js';

/**
 * Advanced HCL Parser using @cdktf/hcl2json
 * Provides 100% HCL compatibility with proper parsing of:
 * - for_each, count, dynamic blocks
 * - Interpolations and expressions
 * - Modules and data sources
 */
export class HCLParser {
    /**
     * Parse Terraform HCL code to JSON
     */
    async parseToJSON(code: string): Promise<any> {
        // hcl2json requires a file, so we create a temp file
        const tempFile = join(tmpdir(), `terraform-${Date.now()}.tf`);

        try {
            writeFileSync(tempFile, code, 'utf-8');
            // @cdktf/hcl2json parse signature: parse(content: string, filename: string)
            const result = await parse(code, tempFile);
            return result;
        } finally {
            try {
                unlinkSync(tempFile);
            } catch (e) {
                // Ignore cleanup errors
            }
        }
    }

    /**
     * Extract resources from parsed HCL
     */
    extractResources(parsed: any): TerraformResource[] {
        const resources: TerraformResource[] = [];

        if (!parsed?.resource) {
            return resources;
        }

        // Iterate through resource types
        for (const [resourceType, resourceInstances] of Object.entries(parsed.resource)) {
            if (typeof resourceInstances !== 'object' || !resourceInstances) {
                continue;
            }

            // Iterate through resource instances
            for (const [resourceName, resourceConfig] of Object.entries(resourceInstances as Record<string, any>)) {
                resources.push({
                    type: resourceType,
                    name: resourceName,
                    attributes: resourceConfig || {},
                    line_start: undefined, // hcl2json doesn't provide line numbers
                    line_end: undefined
                });
            }
        }

        return resources;
    }

    /**
     * Extract variables from parsed HCL
     */
    extractVariables(parsed: any): Record<string, any> {
        const variables: Record<string, any> = {};

        if (parsed?.variable) {
            for (const [varName, varConfig] of Object.entries(parsed.variable)) {
                variables[varName] = varConfig;
            }
        }

        return variables;
    }

    /**
     * Extract outputs from parsed HCL
     */
    extractOutputs(parsed: any): Record<string, any> {
        const outputs: Record<string, any> = {};

        if (parsed?.output) {
            for (const [outputName, outputConfig] of Object.entries(parsed.output)) {
                outputs[outputName] = outputConfig;
            }
        }

        return outputs;
    }

    /**
     * Extract data sources from parsed HCL
     */
    extractDataSources(parsed: any): Array<{ type: string; name: string; attributes: any }> {
        const dataSources: Array<{ type: string; name: string; attributes: any }> = [];

        if (parsed?.data) {
            for (const [dataType, dataInstances] of Object.entries(parsed.data)) {
                if (typeof dataInstances !== 'object' || !dataInstances) {
                    continue;
                }

                for (const [dataName, dataConfig] of Object.entries(dataInstances as Record<string, any>)) {
                    dataSources.push({
                        type: dataType,
                        name: dataName,
                        attributes: dataConfig || {}
                    });
                }
            }
        }

        return dataSources;
    }

    /**
     * Extract locals from parsed HCL
     */
    extractLocals(parsed: any): Record<string, any> {
        if (parsed?.locals && Array.isArray(parsed.locals)) {
            // Merge all locals objects
            return parsed.locals.reduce((acc: any, locals: any) => {
                return { ...acc, ...locals };
            }, {});
        }

        return {};
    }

    /**
     * Resolve variable references in a value
     */
    resolveReferences(value: any, context: { variables: Record<string, any>; locals: Record<string, any> }): any {
        if (typeof value === 'string') {
            // Handle ${var.x} and ${local.x} interpolations
            const varMatch = value.match(/\$\{var\.(\w+)\}/);
            if (varMatch && context.variables[varMatch[1]]) {
                const varValue = context.variables[varMatch[1]].default;
                if (varValue !== undefined) {
                    return varValue;
                }
            }

            const localMatch = value.match(/\$\{local\.(\w+)\}/);
            if (localMatch && context.locals[localMatch[1]]) {
                return context.locals[localMatch[1]];
            }
        }

        return value;
    }

    /**
     * Parse and extract all Terraform components
     */
    async parseComplete(code: string): Promise<{
        resources: TerraformResource[];
        variables: Record<string, any>;
        outputs: Record<string, any>;
        dataSources: Array<{ type: string; name: string; attributes: any }>;
        locals: Record<string, any>;
    }> {
        const parsed = await this.parseToJSON(code);

        return {
            resources: this.extractResources(parsed),
            variables: this.extractVariables(parsed),
            outputs: this.extractOutputs(parsed),
            dataSources: this.extractDataSources(parsed),
            locals: this.extractLocals(parsed)
        };
    }
}
