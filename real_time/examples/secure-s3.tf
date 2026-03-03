# Example of secure S3 bucket configuration
# This follows all security best practices

resource "aws_s3_bucket" "secure_logs" {
  bucket = "my-secure-logs-bucket"

  tags = {
    Name        = "Secure Logs Bucket"
    Environment = "Production"
    ManagedBy   = "Terraform"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "secure_logs" {
  bucket = aws_s3_bucket.secure_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "secure_logs" {
  bucket = aws_s3_bucket.secure_logs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "secure_logs" {
  bucket = aws_s3_bucket.secure_logs.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "secure_logs" {
  bucket = aws_s3_bucket.secure_logs.id

  rule {
    id     = "expire_old_logs"
    status = "Enabled"

    expiration {
      days = 90
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}

resource "aws_s3_bucket_logging" "secure_logs" {
  bucket = aws_s3_bucket.secure_logs.id

  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = "secure-logs/"
}

resource "aws_s3_bucket" "access_logs" {
  bucket = "access-logs-bucket"

  tags = {
    Name = "Access Logs Bucket"
  }
}
