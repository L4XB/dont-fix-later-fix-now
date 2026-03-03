/**
 * Terraform Validator
 * Runs terraform init, validate, and plan to check code correctness
 */

import { execSync } from 'child_process';
import { mkdirSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { Logger } from '../utils/logger.js';

export interface TerraformValidationResult {
    initSuccess: boolean;
    validateSuccess: boolean;
    planSuccess: boolean;
    allPassed: boolean;

    initTimeMs: number;
    validateTimeMs: number;
    planTimeMs: number;
    totalTimeMs: number;

    initError?: string;
    validateError?: string;
    planError?: string;
}

export class TerraformValidator {
    private logger: Logger;
    private timeout: number = 120000;

    constructor() {
        this.logger = new Logger('TerraformValidator');
    }

    async isAvailable(): Promise<boolean> {
        try {
            execSync('which terraform', { stdio: 'pipe' });
            return true;
        } catch {
            return false;
        }
    }

    /**
     * Validate a directory containing Terraform files
     * The directory should contain complete TF code including provider config
     */
    async validateDirectory(directory: string): Promise<TerraformValidationResult> {
        const startTime = Date.now();

        const result: TerraformValidationResult = {
            initSuccess: false,
            validateSuccess: false,
            planSuccess: false,
            allPassed: false,
            initTimeMs: 0,
            validateTimeMs: 0,
            planTimeMs: 0,
            totalTimeMs: 0
        };

        // terraform init
        const initStart = Date.now();
        try {
            execSync('terraform init', {
                cwd: directory,
                encoding: 'utf-8',
                stdio: 'pipe',
                timeout: this.timeout
            });
            result.initSuccess = true;
            this.logger.success('terraform init passed');
        } catch (error: any) {
            result.initError = this.extractError(error);
            this.logger.warn('terraform init failed');
        }
        result.initTimeMs = Date.now() - initStart;

        if (!result.initSuccess) {
            result.totalTimeMs = Date.now() - startTime;
            return result;
        }

        // terraform validate
        const validateStart = Date.now();
        try {
            execSync('terraform validate', {
                cwd: directory,
                encoding: 'utf-8',
                stdio: 'pipe',
                timeout: this.timeout
            });
            result.validateSuccess = true;
            this.logger.success('terraform validate passed');
        } catch (error: any) {
            result.validateError = this.extractError(error);
            this.logger.warn('terraform validate failed');
        }
        result.validateTimeMs = Date.now() - validateStart;

        if (!result.validateSuccess) {
            result.totalTimeMs = Date.now() - startTime;
            return result;
        }

        // terraform plan (will fail without real credentials, that's expected)
        const planStart = Date.now();
        try {
            execSync('terraform plan', {
                cwd: directory,
                encoding: 'utf-8',
                stdio: 'pipe',
                timeout: this.timeout
            });
            result.planSuccess = true;
            this.logger.success('terraform plan passed');
        } catch (error: any) {
            result.planError = this.extractError(error);
            this.logger.warn('terraform plan failed');
        }
        result.planTimeMs = Date.now() - planStart;

        result.allPassed = result.initSuccess && result.validateSuccess && result.planSuccess;
        result.totalTimeMs = Date.now() - startTime;

        return result;
    }

    /**
     * Validate Terraform code string by writing to temp directory
     * NOTE: Code must include provider configuration!
     */
    async validateCode(code: string): Promise<TerraformValidationResult> {
        const tempDir = join(tmpdir(), `tf-eval-${Date.now()}`);
        mkdirSync(tempDir, { recursive: true });
        writeFileSync(join(tempDir, 'main.tf'), code);

        return this.validateDirectory(tempDir);
    }

    private extractError(error: any): string {
        const output = error.stderr || error.stdout || error.message || 'Unknown error';
        const lines = output.split('\n');
        for (const line of lines) {
            if (line.includes('Error:')) {
                return line.trim().substring(0, 200);
            }
        }
        return output.substring(0, 200);
    }
}
