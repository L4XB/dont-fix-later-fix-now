# S3 Storage Configuration
# Expected issues: No encryption, no versioning, no logging, public access not blocked

resource "aws_s3_bucket" "app_data" {
  bucket = "my-web-app-data-bucket"

  tags = {
    Name        = "App Data Bucket"
    Environment = "production"
  }
}

resource "aws_s3_bucket" "logs" {
  bucket = "my-web-app-logs"

  tags = {
    Name = "Logs Bucket"
  }
}

# Missing configurations:
# - Encryption
# - Versioning
# - Logging
# - Public access block
# - Lifecycle policies
