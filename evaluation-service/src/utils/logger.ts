/**
 * Logger Utility
 * Structured logging for evaluation process
 */

export enum LogLevel {
    DEBUG = 0,
    INFO = 1,
    WARN = 2,
    ERROR = 3
}

export class Logger {
    private level: LogLevel;
    private prefix: string;

    constructor(prefix: string = 'Evaluation', level: LogLevel = LogLevel.INFO) {
        this.prefix = prefix;
        this.level = level;
    }

    debug(message: string, ...args: any[]): void {
        if (this.level <= LogLevel.DEBUG) {
            console.log(`[DEBUG] [${this.prefix}] ${message}`, ...args);
        }
    }

    info(message: string, ...args: any[]): void {
        if (this.level <= LogLevel.INFO) {
            console.log(`[INFO] [${this.prefix}] ${message}`, ...args);
        }
    }

    warn(message: string, ...args: any[]): void {
        if (this.level <= LogLevel.WARN) {
            console.warn(`[WARN] [${this.prefix}] ${message}`, ...args);
        }
    }

    error(message: string, error?: Error): void {
        if (this.level <= LogLevel.ERROR) {
            console.error(`[ERROR] [${this.prefix}] ${message}`);
            if (error) {
                console.error(error);
            }
        }
    }

    section(title: string): void {
        const line = '='.repeat(70);
        console.log(`\n${line}`);
        console.log(title);
        console.log(line);
    }

    subsection(title: string): void {
        console.log(`\n--- ${title} ---`);
    }

    success(message: string): void {
        console.log(`✅ ${message}`);
    }

    failure(message: string): void {
        console.log(`❌ ${message}`);
    }

    progress(current: number, total: number, item?: string): void {
        const percentage = ((current / total) * 100).toFixed(1);
        const bar = this.createProgressBar(current, total);
        const itemText = item ? ` - ${item}` : '';
        console.log(`[${bar}] ${percentage}% (${current}/${total})${itemText}`);
    }

    private createProgressBar(current: number, total: number, width: number = 20): string {
        const filled = Math.floor((current / total) * width);
        const empty = width - filled;
        return '█'.repeat(filled) + '░'.repeat(empty);
    }
}

export const defaultLogger = new Logger();
