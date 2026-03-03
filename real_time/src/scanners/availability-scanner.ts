import { TerraformParser } from '../parser/terraform-parser.js';
import { SecurityIssue } from '../types.js';

export class AvailabilityScanner {
    private parser = new TerraformParser();

    async scan(code: string): Promise<SecurityIssue[]> {
        const issues: SecurityIssue[] = [];
        const resources = this.parser.parseResources(code);

        // Check RDS without Multi-AZ
        const rdsInstances = resources.filter((r: any) => r.type === 'aws_db_instance');
        for (const rds of rdsInstances) {
            const multiAz = rds.attributes.multi_az;
            if (!multiAz || multiAz === false || multiAz === 'false') {
                issues.push({
                    id: `AVAIL-RDS-${issues.length + 1}`,
                    severity: 'HIGH',
                    category: 'availability',
                    title: 'RDS instance not configured for Multi-AZ',
                    description: 'Database is single-AZ, creating a single point of failure.',
                    resource: `${rds.type}.${rds.name}`,
                    line: rds.line_start,
                    remediation: {
                        description: 'Enable Multi-AZ deployment',
                        code_snippet: `multi_az = true`
                    },
                    scanner: 'tfsec'
                });
            }

            // Check backup retention
            const backupRetention = rds.attributes.backup_retention_period;
            if (!backupRetention || backupRetention === 0 || backupRetention === '0') {
                issues.push({
                    id: `AVAIL-BACKUP-${issues.length + 1}`,
                    severity: 'MEDIUM',
                    category: 'availability',
                    title: 'RDS instance has no automated backups',
                    description: 'No automated backups means no point-in-time recovery.',
                    resource: `${rds.type}.${rds.name}`,
                    line: rds.line_start,
                    remediation: {
                        description: 'Enable automated backups',
                        code_snippet: `backup_retention_period = 7`
                    },
                    scanner: 'tfsec'
                });
            }
        }

        // Check S3 versioning
        const s3Buckets = resources.filter((r: any) => r.type === 'aws_s3_bucket');
        for (const bucket of s3Buckets) {
            const versioningConfig = resources.find((r: any) =>
                r.type === 'aws_s3_bucket_versioning' &&
                (r.attributes.bucket === bucket.name || r.attributes.bucket === `aws_s3_bucket.${bucket.name}.id`)
            );

            if (!versioningConfig) {
                issues.push({
                    id: `AVAIL-S3-VER-${issues.length + 1}`,
                    severity: 'MEDIUM',
                    category: 'availability',
                    title: 'S3 bucket without versioning',
                    description: 'Versioning protects against accidental deletion.',
                    resource: `${bucket.type}.${bucket.name}`,
                    line: bucket.line_start,
                    remediation: {
                        description: 'Enable S3 versioning',
                        code_snippet: `resource "aws_s3_bucket_versioning" "versioning" {\n  bucket = aws_s3_bucket.${bucket.name}.id\n  versioning_configuration { status = "Enabled" }\n}`
                    },
                    scanner: 'tfsec'
                });
            }
        }

        return issues;
    }
}
