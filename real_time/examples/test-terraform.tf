# Example Terraform code for testing the MCP server
# This intentionally has security issues for demonstration

resource "aws_s3_bucket" "example" {
  bucket = "my-test-bucket"
  # Missing: encryption, public access block, versioning
}

resource "aws_db_instance" "example" {
  allocated_storage    = 10
  engine               = "mysql"
  instance_class       = "db.t3.micro"
  username             = "admin"
  password             = "hardcodedpassword123"  # Security issue!
  publicly_accessible  = true                     # Security issue!
  # Missing: encryption, backup retention
}

resource "aws_security_group" "allow_all" {
  name        = "allow_all"
  description = "Allow all inbound traffic"

  ingress {
    description = "Allow everything"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]  # Security issue!
  }
}

resource "aws_iam_role_policy" "admin" {
  name = "admin_policy"
  role = aws_iam_role.example.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "*"              # Security issue!
        Effect = "Allow"
        Resource = "*"            # Security issue!
      }
    ]
  })
}
