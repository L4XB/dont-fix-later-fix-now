#!/usr/bin/env node

/**
 * Post-Hoc Service
 * Scans Terraform code and generates LLM-friendly reports
 * 
 * Usage:
 *   npm run scan -- <file.tf>           Scan a file and print report
 *   npm run scan -- --code "..."        Scan inline code
 *   npm run report -- <file.tf> -o md   Generate markdown report
 */

import { readdir, readFile, stat, writeFile } from 'fs/promises';
import { join } from 'path';
import { ReportGenerator } from './report-generator.js';
import { ScannerManager } from './scanners/scanner-manager.js';

async function main() {
    const args = process.argv.slice(2);

    if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
        printUsage();
        process.exit(0);
    }

    const command = args[0];

    if (command === 'scan' || command === 'report') {
        await runScan(args.slice(1));
    } else if (command === 'check') {
        await checkScanners();
    } else {
        // Assume it's a file path
        await runScan(args);
    }
}

async function runScan(args: string[]) {
    let code: string | undefined;
    let targetPath: string | undefined;
    let format: 'markdown' | 'json' | 'plain' = 'markdown';
    let outputFile: string | null = null;

    // Parse arguments
    for (let i = 0; i < args.length; i++) {
        if (args[i] === '--code' || args[i] === '-c') {
            code = args[++i];
        } else if (args[i] === '--format' || args[i] === '-f') {
            format = args[++i] as any;
        } else if (args[i] === '--output' || args[i] === '-o') {
            outputFile = args[++i];
        } else if (!args[i].startsWith('-')) {
            targetPath = args[i];
        }
    }

    // Load code from file or directory
    if (!code && targetPath) {
        const stats = await stat(targetPath);

        if (stats.isDirectory()) {
            const files = await findTerraformFiles(targetPath);
            if (files.length === 0) {
                console.error(`❌ No .tf files found in ${targetPath}`);
                process.exit(1);
            }

            console.log(`📂 Found ${files.length} Terraform files:`);
            const contents: string[] = [];
            for (const file of files) {
                console.log(`   📄 ${file}`);
                const content = await readFile(file, 'utf-8');
                contents.push(`# File: ${file}\n${content}`);
            }
            code = contents.join('\n\n');
        } else {
            code = await readFile(targetPath, 'utf-8');
        }
    }

    if (!code) {
        console.error('❌ No Terraform code provided');
        console.error('   Use: npm run scan -- <file.tf>');
        console.error('   Or:  npm run scan -- <directory>');
        console.error('   Or:  npm run scan -- --code "resource..."');
        process.exit(1);
    }

    console.log('╔════════════════════════════════════════════════════════════╗');
    console.log('║           POST-HOC SECURITY SCANNER                        ║');
    console.log('╚════════════════════════════════════════════════════════════╝');
    console.log('');

    // Run scan
    const scanner = new ScannerManager();
    console.log('🔍 Starting security scan...\n');

    const scanResult = await scanner.scanAll(code);

    console.log('');
    console.log('════════════════════════════════════════════════════════════');
    console.log(`📊 SCAN COMPLETE in ${scanResult.scanTimeMs}ms`);
    console.log(`   CRITICAL: ${scanResult.summary.critical}`);
    console.log(`   HIGH:     ${scanResult.summary.high}`);
    console.log(`   MEDIUM:   ${scanResult.summary.medium}`);
    console.log(`   LOW:      ${scanResult.summary.low}`);
    console.log('════════════════════════════════════════════════════════════');
    console.log('');

    // Generate report
    const reportGen = new ReportGenerator();
    let report;

    switch (format) {
        case 'json':
            report = reportGen.generateJSON(scanResult, code);
            break;
        case 'plain':
            report = reportGen.generatePlain(scanResult);
            break;
        default:
            report = reportGen.generateMarkdown(scanResult, code);
    }

    if (outputFile) {
        await writeFile(outputFile, report.content);
        console.log(`📄 Report saved to: ${outputFile}`);
    } else {
        console.log('📄 LLM REPORT (copy this to your LLM):');
        console.log('════════════════════════════════════════════════════════════');
        console.log('');
        console.log(report.content);
    }
}

async function checkScanners() {
    console.log('🔧 Checking scanner availability...\n');

    const scanner = new ScannerManager();
    const status = await scanner.checkAvailability();

    for (const [name, available] of Object.entries(status)) {
        console.log(`  ${available ? '✅' : '❌'} ${name}`);
    }
}

/**
 * Recursively find all .tf files in a directory
 */
async function findTerraformFiles(dir: string): Promise<string[]> {
    const files: string[] = [];
    const entries = await readdir(dir, { withFileTypes: true });

    for (const entry of entries) {
        const fullPath = join(dir, entry.name);

        if (entry.isDirectory()) {
            if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === '.terraform') {
                continue;
            }
            const subFiles = await findTerraformFiles(fullPath);
            files.push(...subFiles);
        } else if (entry.name.endsWith('.tf')) {
            files.push(fullPath);
        }
    }

    return files;
}

function printUsage() {
    console.log(`
╔════════════════════════════════════════════════════════════╗
║           POST-HOC SECURITY SCANNER                        ║
╚════════════════════════════════════════════════════════════╝

Scans Terraform code and generates LLM-friendly security reports.

USAGE:
  npm run scan -- <file.tf>                    Scan single file
  npm run scan -- <directory>                  Scan all .tf files in directory
  npm run scan -- <file.tf> -f json            JSON report format
  npm run scan -- <file.tf> -o report.md       Save report to file
  npm run scan -- check                        Check scanner availability

OPTIONS:
  -f, --format <format>    Report format: markdown, json, plain
  -o, --output <file>      Save report to file
  -h, --help               Show this help

WORKFLOW:
  1. Generate Terraform code with LLM (no security feedback)
  2. Run this scanner on the generated code or directory
  3. Copy the report to your LLM and ask it to fix the issues
  4. Compare with real-time MCP approach using evaluation-service
`);
}

main().catch((error) => {
    console.error('❌ Fatal error:', error.message);
    process.exit(1);
});
