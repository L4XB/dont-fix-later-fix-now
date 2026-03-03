/**
 * File Utilities
 * Helper functions for file operations and Terraform file discovery
 */

import { createHash } from 'crypto';
import { existsSync, readFileSync, readdirSync, statSync } from 'fs';
import { basename, dirname, extname, join } from 'path';

/**
 * Find all Terraform files in a directory (recursive)
 */
export function findTerraformFiles(directory: string): string[] {
    const terraformFiles: string[] = [];

    if (!existsSync(directory)) {
        throw new Error(`Directory does not exist: ${directory}`);
    }

    const stat = statSync(directory);

    // If it's a file, check if it's a .tf file
    if (stat.isFile()) {
        if (isTerraformFile(directory)) {
            terraformFiles.push(directory);
        }
        return terraformFiles;
    }

    // If it's a directory, recursively search
    if (stat.isDirectory()) {
        const entries = readdirSync(directory);

        for (const entry of entries) {
            const fullPath = join(directory, entry);
            const entryStat = statSync(fullPath);

            if (entryStat.isDirectory()) {
                // Skip common directories to ignore
                if (shouldSkipDirectory(entry)) {
                    continue;
                }

                // Recursively search subdirectories
                const subFiles = findTerraformFiles(fullPath);
                terraformFiles.push(...subFiles);
            } else if (entryStat.isFile() && isTerraformFile(fullPath)) {
                terraformFiles.push(fullPath);
            }
        }
    }

    return terraformFiles;
}

/**
 * Check if file is a Terraform file
 */
export function isTerraformFile(filePath: string): boolean {
    const ext = extname(filePath);
    return ext === '.tf';
}

/**
 * Check if directory should be skipped
 */
function shouldSkipDirectory(dirName: string): boolean {
    const skipDirs = [
        'node_modules',
        '.git',
        '.terraform',
        'build',
        'dist',
        '.vscode',
        '.idea'
    ];

    return skipDirs.includes(dirName) || dirName.startsWith('.');
}

/**
 * Group Terraform files by directory
 */
export interface TerraformFileGroup {
    directory: string;
    files: string[];
    totalFiles: number;
}

export function groupTerraformFilesByDirectory(files: string[]): TerraformFileGroup[] {
    const groups = new Map<string, string[]>();

    for (const file of files) {
        const dir = dirname(file);

        if (!groups.has(dir)) {
            groups.set(dir, []);
        }

        groups.get(dir)!.push(file);
    }

    return Array.from(groups.entries()).map(([directory, files]) => ({
        directory,
        files,
        totalFiles: files.length
    }));
}

/**
 * Read Terraform file content
 */
export function readTerraformFile(filePath: string): string {
    if (!existsSync(filePath)) {
        throw new Error(`File does not exist: ${filePath}`);
    }

    if (!isTerraformFile(filePath)) {
        throw new Error(`Not a Terraform file: ${filePath}`);
    }

    return readFileSync(filePath, 'utf-8');
}

/**
 * Calculate file checksum for reproducibility
 */
export function calculateChecksum(filePath: string): string {
    const content = readFileSync(filePath, 'utf-8');
    return createHash('sha256').update(content).digest('hex');
}

/**
 * Calculate checksums for multiple files
 */
export function calculateChecksums(files: string[]): Record<string, string> {
    const checksums: Record<string, string> = {};

    for (const file of files) {
        const relativeName = basename(file);
        checksums[relativeName] = calculateChecksum(file);
    }

    return checksums;
}

/**
 * Validate that path exists and is accessible
 */
export function validatePath(path: string): { valid: boolean; error?: string } {
    try {
        if (!existsSync(path)) {
            return { valid: false, error: 'Path does not exist' };
        }

        statSync(path); // Check if accessible
        return { valid: true };
    } catch (error) {
        return {
            valid: false,
            error: error instanceof Error ? error.message : 'Unknown error'
        };
    }
}

/**
 * Get file statistics
 */
export interface FileStats {
    path: string;
    size: number;
    lines: number;
    created: Date;
    modified: Date;
}

export function getFileStats(filePath: string): FileStats {
    const stat = statSync(filePath);
    const content = readFileSync(filePath, 'utf-8');
    const lines = content.split('\n').length;

    return {
        path: filePath,
        size: stat.size,
        lines,
        created: stat.birthtime,
        modified: stat.mtime
    };
}

/**
 * Discover test cases from directory structure
 */
export interface DiscoveredTestCase {
    id: string;
    name: string;
    directory: string;
    files: string[];
    complexity?: 'simple' | 'medium' | 'complex';
}

export function discoverTestCases(baseDirectory: string): DiscoveredTestCase[] {
    const testCases: DiscoveredTestCase[] = [];
    const groups = groupTerraformFilesByDirectory(findTerraformFiles(baseDirectory));

    for (const group of groups) {
        const dirName = basename(group.directory);
        const parentDir = basename(dirname(group.directory));

        // Determine complexity from directory structure
        let complexity: 'simple' | 'medium' | 'complex' | undefined;
        if (['simple', 'medium', 'complex'].includes(parentDir)) {
            complexity = parentDir as 'simple' | 'medium' | 'complex';
        }

        // Generate test case ID
        const id = complexity
            ? `${complexity}_${dirName}`
            : dirName;

        testCases.push({
            id,
            name: dirName.replace(/_/g, ' '),
            directory: group.directory,
            files: group.files,
            complexity
        });
    }

    return testCases;
}
