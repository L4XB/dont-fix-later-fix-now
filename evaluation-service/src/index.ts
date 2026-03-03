/**
 * Evaluation Service Main Entry Point
 * Compares Real-Time vs Post-Hoc IaC security approaches
 */

export { CodeComparator, ComparisonResult as CodeComparisonResult, ComparisonInput } from './comparison/comparator.js';
export * from './core/evaluator.js';
export * from './ground-truth/consensus-builder.js';
export * from './metrics/calculator.js';
export * from './reports/json-reporter.js';
export * from './scanners/base-scanner.js';
export * from './scanners/scanner-manager.js';
export * from './terraform/validator.js';
export * from './types/index.js';
export * from './utils/file-utils.js';
export * from './utils/logger.js';

import { existsSync } from 'fs';
import { appendFile, readdir, readFile, stat, writeFile } from 'fs/promises';
import { basename, join } from 'path';
import { CodeComparator } from './comparison/comparator.js';
import { ScannerManager } from './scanners/scanner-manager.js';
import { SingleScanner } from './single-scanner.js';
import { Logger } from './utils/logger.js';

const logger = new Logger('EvaluationService');

/**
 * Main CLI Entry Point
 */
async function main() {
    const args = process.argv.slice(2);

    if (args.length === 0) {
        printUsage();
        process.exit(1);
    }

    const command = args[0];

    switch (command) {
        case 'compare':
            await compareCommand(args.slice(1));
            break;
        case 'scan':
            await scanCommand(args.slice(1));
            break;
        case 'check':
            await checkScannersCommand();
            break;
        case 'help':
            printUsage();
            break;
        default:
            logger.error(`Unknown command: ${command}`);
            printUsage();
            process.exit(1);
    }
}

/**
 * Compare two Terraform files (real-time vs post-hoc results)
 */
async function compareCommand(args: string[]) {
    let realTimeFile: string | undefined;
    let postHocFile: string | undefined;
    let testCaseId = 'test-1';
    let testCaseName = 'Comparison';
    let outputFile: string | undefined;

    // Parse arguments
    for (let i = 0; i < args.length; i++) {
        if (args[i] === '--realtime' || args[i] === '-r') {
            realTimeFile = args[++i];
        } else if (args[i] === '--posthoc' || args[i] === '-p') {
            postHocFile = args[++i];
        } else if (args[i] === '--id') {
            testCaseId = args[++i];
        } else if (args[i] === '--name' || args[i] === '-n') {
            testCaseName = args[++i];
        } else if (args[i] === '--output' || args[i] === '-o') {
            outputFile = args[++i];
        }
    }

    if (!realTimeFile || !postHocFile) {
        logger.error('Please provide both files:');
        logger.error('  --realtime <file.tf>  Real-time MCP result');
        logger.error('  --posthoc <file.tf>   Post-hoc manual fix result');
        process.exit(1);
    }

    logger.section('📊 EVALUATION: Real-Time vs Post-Hoc');
    logger.info(`Real-Time file: ${realTimeFile}`);
    logger.info(`Post-Hoc file:  ${postHocFile}`);

    const realTimeCode = await readFile(realTimeFile, 'utf-8');
    const postHocCode = await readFile(postHocFile, 'utf-8');

    const comparator = new CodeComparator();
    const result = await comparator.compare({
        testCaseId,
        testCaseName,
        originalPrompt: '',
        realTimeCode,
        postHocCode
    });

    // Print results
    console.log('\n');
    console.log('╔════════════════════════════════════════════════════════════╗');
    console.log('║                    EVALUATION RESULTS                      ║');
    console.log('╚════════════════════════════════════════════════════════════╝');
    console.log('');
    console.log('┌─────────────────────────────────────────────────────────────┐');
    console.log('│ APPROACH      │ CRIT │ HIGH │ MED  │ LOW  │ TOTAL │ SCORE  │');
    console.log('├─────────────────────────────────────────────────────────────┤');
    console.log(`│ Real-Time     │  ${pad(result.realTime.summary.critical)}  │  ${pad(result.realTime.summary.high)}  │  ${pad(result.realTime.summary.medium)}  │  ${pad(result.realTime.summary.low)}  │  ${pad(result.realTime.summary.total)}   │  ${pad(result.metrics.realTimeWeightedScore)}    │`);
    console.log(`│ Post-Hoc      │  ${pad(result.postHoc.summary.critical)}  │  ${pad(result.postHoc.summary.high)}  │  ${pad(result.postHoc.summary.medium)}  │  ${pad(result.postHoc.summary.low)}  │  ${pad(result.postHoc.summary.total)}   │  ${pad(result.metrics.postHocWeightedScore)}    │`);
    console.log('└─────────────────────────────────────────────────────────────┘');
    console.log('');
    console.log(`🏆 WINNER: ${result.winner.toUpperCase()}`);
    console.log(`   Reason: ${result.winnerReason}`);

    if (result.metrics.percentageImprovement !== 0) {
        const better = result.winner === 'real_time' ? 'Real-Time' : 'Post-Hoc';
        console.log(`   ${better} is ${Math.abs(result.metrics.percentageImprovement).toFixed(1)}% better`);
    }
    console.log('');

    // Save results
    if (outputFile) {
        await writeFile(outputFile, JSON.stringify(result, null, 2));
        logger.success(`Results saved to: ${outputFile}`);
    }
}

// CSV file for evaluation results
const CSV_FILE = 'evaluation-results.csv';
const CSV_HEADER = 'timestamp,evaluation_type,task_name,iteration,llm_model,target_path,files_count,lines_of_code,resources_count,scan_time_ms,runs_performed,consistency_rate,critical,high,medium,low,total_issues,weighted_score,tf_init,tf_validate,tf_plan,tf_all_passed,tf_error,issues_by_category,issues_by_scanner,issue_ids,scanners_used\n';

/**
 * Count lines of code and resources in Terraform code
 */
function analyzeCode(code: string): { linesOfCode: number; resourcesCount: number } {
    const lines = code.split('\n').filter(l => l.trim() && !l.trim().startsWith('#')).length;
    const resourceMatches = code.match(/resource\s+"[^"]+"\s+"[^"]+"/g) || [];
    return {
        linesOfCode: lines,
        resourcesCount: resourceMatches.length
    };
}

/**
 * Append result to CSV file
 */
async function appendToCSV(data: {
    evaluationType: string;
    taskName: string;
    iteration: number;
    llmModel: string;
    targetPath: string;
    filesCount: number;
    linesOfCode: number;
    resourcesCount: number;
    result: any;
}) {
    const csvPath = join(process.cwd(), CSV_FILE);

    // Create file with header if it doesn't exist
    if (!existsSync(csvPath)) {
        await writeFile(csvPath, CSV_HEADER);
    }

    // Format issues by category
    const byCategory = Object.entries(data.result.byCategory || {})
        .map(([k, v]) => `${k}:${v}`)
        .join(';') || 'none';

    // Format issues by scanner
    const byScanner = Object.entries(data.result.byScanner || {})
        .map(([k, v]) => `${k}:${v}`)
        .join(';') || 'none';

    // Get unique issue IDs
    const issueIds = (data.result.issues || [])
        .map((i: any) => i.id)
        .filter((id: string, idx: number, arr: string[]) => arr.indexOf(id) === idx)
        .join(';') || 'none';

    // Terraform validation results
    const tfValidation = data.result.terraformValidation;
    const tfInit = tfValidation?.initSuccess ?? 'N/A';
    const tfValidate = tfValidation?.validateSuccess ?? 'N/A';
    const tfPlan = tfValidation?.planSuccess ?? 'N/A';
    const tfAllPassed = tfValidation?.allPassed ?? 'N/A';
    const tfError = tfValidation?.initError || tfValidation?.validateError || tfValidation?.planError || '';

    const row = [
        new Date().toISOString(),
        data.evaluationType,
        data.taskName,
        data.iteration,
        data.llmModel,
        data.targetPath,
        data.filesCount,
        data.linesOfCode,
        data.resourcesCount,
        data.result.scanTimeMs,
        data.result.runsPerformed,
        data.result.consistencyRate.toFixed(3),
        data.result.summary.critical,
        data.result.summary.high,
        data.result.summary.medium,
        data.result.summary.low,
        data.result.summary.total,
        data.result.weightedScore,
        tfInit,
        tfValidate,
        tfPlan,
        tfAllPassed,
        `"${tfError.replace(/"/g, "'").substring(0, 100)}"`,
        `"${byCategory}"`,
        `"${byScanner}"`,
        `"${issueIds}"`,
        data.result.scannersUsed.join(';')
    ].join(',');

    await appendFile(csvPath, row + '\n');
    return csvPath;
}

/**
 * Scan Terraform file(s) or directory
 */
async function scanCommand(args: string[]) {
    let targetPath: string | undefined;
    let outputFile: string | undefined;
    let showIssues = false;
    let evaluationType: string | undefined;
    let taskName: string | undefined;
    let iteration = 1;
    let llmModel = 'unknown';
    let skipTerraform = false;

    // Parse arguments
    for (let i = 0; i < args.length; i++) {
        if (args[i] === '--output' || args[i] === '-o') {
            outputFile = args[++i];
        } else if (args[i] === '--issues' || args[i] === '-i') {
            showIssues = true;
        } else if (args[i] === '--type' || args[i] === '-t') {
            evaluationType = args[++i];
            if (!['baseline', 'mcp', 'post-hoc'].includes(evaluationType)) {
                logger.error('Type must be: baseline, mcp, or post-hoc');
                process.exit(1);
            }
        } else if (args[i] === '--task') {
            taskName = args[++i];
        } else if (args[i] === '--iteration' || args[i] === '-n') {
            iteration = parseInt(args[++i], 10);
        } else if (args[i] === '--model' || args[i] === '-m') {
            llmModel = args[++i];
        } else if (args[i] === '--skip-terraform' || args[i] === '--no-tf') {
            skipTerraform = true;
        } else if (!args[i].startsWith('-')) {
            targetPath = args[i];
        }
    }

    if (!targetPath) {
        logger.error('Please provide a .tf file or directory path');
        process.exit(1);
    }

    // Auto-generate task name from path if not provided
    if (!taskName) {
        taskName = basename(targetPath).replace('.tf', '');
    }

    // Check if it's a directory or file
    const stats = await stat(targetPath);
    let code: string;
    let fileCount = 1;

    if (stats.isDirectory()) {
        // Find all .tf files in directory
        const files = await findTerraformFiles(targetPath);
        if (files.length === 0) {
            logger.error(`No .tf files found in ${targetPath}`);
            process.exit(1);
        }

        fileCount = files.length;
        logger.section(`🔍 Scanning ${fileCount} Terraform files`);

        // Concatenate all files
        const contents: string[] = [];
        for (const file of files) {
            logger.info(`  📄 ${file}`);
            const content = await readFile(file, 'utf-8');
            contents.push(`# File: ${file}\n${content}`);
        }
        code = contents.join('\n\n');
    } else {
        logger.section('🔍 Scanning Terraform Code');
        logger.info(`Target: ${targetPath}`);
        code = await readFile(targetPath, 'utf-8');
    }

    const scanner = new SingleScanner();
    // If scanning a directory, pass it for terraform validation
    const scanOptions = {
        skipTerraformValidation: skipTerraform,
        directory: stats.isDirectory() ? targetPath : undefined
    };
    const result = await scanner.scan(code, scanOptions);

    // Print results
    console.log('\n');
    console.log('╔════════════════════════════════════════════════════════════╗');
    console.log('║                    SCAN RESULTS                            ║');
    console.log('╚════════════════════════════════════════════════════════════╝');
    console.log('');
    console.log(`  ⏱️  Scan time: ${result.scanTimeMs}ms (${result.runsPerformed} runs)`);
    console.log(`  🔧 Scanners: ${result.scannersUsed.join(', ') || 'none'}`);
    console.log(`  📊 Consistency: ${(result.consistencyRate * 100).toFixed(0)}% (${result.summary.total}/${result.allIssuesFound} issues)`);
    console.log('');
    console.log('  ┌────────────────────────────────────────┐');
    console.log('  │ SEVERITY     │ COUNT                   │');
    console.log('  ├────────────────────────────────────────┤');
    console.log(`  │ 🔴 CRITICAL  │ ${pad(result.summary.critical)}                      │`);
    console.log(`  │ 🟠 HIGH      │ ${pad(result.summary.high)}                      │`);
    console.log(`  │ 🟡 MEDIUM    │ ${pad(result.summary.medium)}                      │`);
    console.log(`  │ 🟢 LOW       │ ${pad(result.summary.low)}                      │`);
    console.log('  ├────────────────────────────────────────┤');
    console.log(`  │ TOTAL        │ ${pad(result.summary.total)}                      │`);
    console.log(`  │ WEIGHTED     │ ${pad(result.weightedScore)}                      │`);
    console.log('  └────────────────────────────────────────┘');
    console.log('');

    // Show Terraform validation results
    if (result.terraformValidation) {
        const tf = result.terraformValidation;
        console.log('  TERRAFORM VALIDATION:');
        console.log(`    ${tf.initSuccess ? '✅' : '❌'} terraform init     (${tf.initTimeMs}ms)`);
        console.log(`    ${tf.validateSuccess ? '✅' : '❌'} terraform validate (${tf.validateTimeMs}ms)`);
        console.log(`    ${tf.planSuccess ? '✅' : '❌'} terraform plan     (${tf.planTimeMs}ms)`);
        if (!tf.allPassed) {
            const error = tf.initError || tf.validateError || tf.planError;
            if (error) {
                console.log(`    ⚠️  Error: ${error}`);
            }
        }
        console.log('');
    }

    // Show issues if requested
    if (showIssues && result.issues.length > 0) {
        console.log('  ISSUES:');
        for (const issue of result.issues) {
            const icon = issue.severity === 'CRITICAL' ? '🔴' :
                issue.severity === 'HIGH' ? '🟠' :
                    issue.severity === 'MEDIUM' ? '🟡' : '🟢';
            console.log(`    ${icon} [${issue.severity}] ${issue.title}`);
            console.log(`       Resource: ${issue.resource}`);
        }
        console.log('');
    }

    // Save to file if requested
    if (outputFile) {
        await writeFile(outputFile, JSON.stringify(result, null, 2));
        logger.success(`Results saved to: ${outputFile}`);
    }

    // Append to CSV if evaluation type is specified
    if (evaluationType) {
        const codeAnalysis = analyzeCode(code);
        const csvPath = await appendToCSV({
            evaluationType,
            taskName: taskName!,
            iteration,
            llmModel,
            targetPath,
            filesCount: fileCount,
            linesOfCode: codeAnalysis.linesOfCode,
            resourcesCount: codeAnalysis.resourcesCount,
            result
        });
        logger.success(`📊 Appended to CSV: ${csvPath}`);
        console.log(`   Type: ${evaluationType.toUpperCase()}, Task: ${taskName}, Iteration: ${iteration}, Model: ${llmModel}`);
    }
}

/**
 * Check available scanners
 */
async function checkScannersCommand() {
    logger.section('🔧 Checking Scanner Availability');

    const scanner = new ScannerManager();
    const status = await scanner.checkAvailableScanners();

    for (const s of status) {
        const icon = s.available ? '✅' : '❌';
        const version = s.version ? ` (${s.version})` : '';
        console.log(`  ${icon} ${s.scanner}${version}`);
    }
}

function pad(num: number): string {
    return num.toString().padStart(2, ' ');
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
            // Skip common non-terraform directories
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
╔════════════════════════════════════════════════════════════════╗
║         IaC Security Evaluation Service                        ║
╚════════════════════════════════════════════════════════════════╝

USAGE:
  npm run evaluate -- <command> [options]

COMMANDS:
  scan       Scan a Terraform file/directory and get security score
  compare    Compare two Terraform files (optional)
  check      Check which scanners are available
  help       Show this help

SCAN OPTIONS:
  -t, --type <type>       Evaluation type: baseline, mcp, or post-hoc
                          (Required for CSV logging)
  --task <name>           Task name for CSV logging (auto-generated if not set)
  -n, --iteration <num>   Iteration number (default: 1)
  -m, --model <name>      LLM model name (e.g., "claude-3.5-sonnet", "gpt-4")
  -o, --output <file>     Save JSON results to file
  -i, --issues            Show individual issues
  --skip-terraform        Skip terraform init/validate/plan checks

EXAMPLES:
  # Full evaluation with all metadata
  npm run evaluate -- scan ./task1 -t baseline --task "s3-bucket" -n 1 -m "claude-3.5"
  npm run evaluate -- scan ./task1 -t mcp --task "s3-bucket" -n 1 -m "claude-3.5"
  npm run evaluate -- scan ./task1 -t post-hoc --task "s3-bucket" -n 1 -m "claude-3.5"

  # Quick scan without CSV logging
  npm run evaluate -- scan code.tf -i

CSV OUTPUT:
  Results are automatically appended to: evaluation-results.csv
  
  Columns:
    timestamp, evaluation_type, task_name, iteration, llm_model, target_path,
    files_count, lines_of_code, resources_count, scan_time_ms, runs_performed,
    consistency_rate, critical, high, medium, low, total_issues, weighted_score,
    tf_init, tf_validate, tf_plan, tf_all_passed, tf_error,
    issues_by_category, issues_by_scanner, issue_ids, scanners_used

TERRAFORM VALIDATION:
  If terraform is available, the following checks are performed:
    - terraform init      (downloads providers)
    - terraform validate  (syntax check)
    - terraform plan      (resource validation)
  
  This verifies the generated code is syntactically correct and deployable.
`);
}

// Run main if this is the entry point
if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch((error) => {
        logger.error('Fatal error', error);
        process.exit(1);
    });
}
