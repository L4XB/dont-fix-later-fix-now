#!/usr/bin/env node

/**
 * Test Script - Run scanners on test case
 */

import { readFileSync } from 'fs';
import { ScannerManager } from './build/scanners/scanner-manager.js';

async function test() {
    console.log('\n🔍 Testing Scanner System\n');
    console.log('='.repeat(70));

    const manager = new ScannerManager();

    // Check scanner availability
    console.log('\n1️⃣  Checking Scanner Availability...\n');
    const status = await manager.checkAvailableScanners();

    const available = status.filter(s => s.available);
    console.log(`\n✅ ${available.length}/5 scanners available\n`);

    if (available.length === 0) {
        console.log('❌ No scanners available. Please install at least one:');
        console.log('   pip install checkov');
        console.log('   brew install tfsec');
        return;
    }

    // Read test case files
    console.log('\n2️⃣  Reading Test Case Files...\n');

    const files = [
        'data/test-cases/medium/web-app-stack/vpc.tf',
        'data/test-cases/medium/web-app-stack/storage/s3.tf',
        'data/test-cases/medium/web-app-stack/database/rds.tf',
        'data/test-cases/medium/web-app-stack/compute/ec2.tf'
    ];

    let combinedCode = '';
    for (const file of files) {
        try {
            const content = readFileSync(file, 'utf-8');
            combinedCode += content + '\n\n';
            console.log(`✓ ${file}`);
        } catch (error) {
            console.log(`✗ ${file} - ${error.message}`);
        }
    }

    // Run scanners
    console.log('\n3️⃣  Running Scanners...\n');
    console.log('='.repeat(70));

    const result = await manager.runAllScanners(combinedCode);

    console.log('\n='.repeat(70));
    console.log('📊 RESULTS');
    console.log('='.repeat(70));

    console.log(`\nScanners Run: ${result.scannersRun}`);
    console.log(`Succeeded: ${result.scannersSucceeded}`);
    console.log(`Failed: ${result.scannersFailed}`);
    console.log(`Total Time: ${result.totalExecutionTimeMs}ms`);
    console.log(`Total Issues Found: ${result.aggregatedIssues.length}`);

    // Show issues by scanner
    console.log('\n📋 Issues by Scanner:');
    for (const scanResult of result.results) {
        console.log(`\n  ${scanResult.scanner}:`);
        console.log(`    Issues: ${scanResult.totalIssues}`);
        console.log(`    Time: ${scanResult.executionTimeMs}ms`);
        console.log(`    By Severity:`);
        console.log(`      CRITICAL: ${scanResult.bySeverity.CRITICAL}`);
        console.log(`      HIGH: ${scanResult.bySeverity.HIGH}`);
        console.log(`      MEDIUM: ${scanResult.bySeverity.MEDIUM}`);
        console.log(`      LOW: ${scanResult.bySeverity.LOW}`);
    }

    // Show sample issues
    if (result.aggregatedIssues.length > 0) {
        console.log('\n🔍 Sample Issues (first 5):');
        for (let i = 0; i < Math.min(5, result.aggregatedIssues.length); i++) {
            const issue = result.aggregatedIssues[i];
            console.log(`\n  ${i + 1}. [${issue.severity}] ${issue.title}`);
            console.log(`     Resource: ${issue.resource}`);
            console.log(`     Scanner: ${issue.scanner}`);
            console.log(`     Description: ${issue.description.substring(0, 80)}...`);
        }
    }

    console.log('\n' + '='.repeat(70));
    console.log('✅ Scanner Test Complete!\n');
}

test().catch(console.error);
