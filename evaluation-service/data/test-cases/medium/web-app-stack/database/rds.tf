# RDS Database Configuration
# Expected issues: No encryption, publicly accessible, no backup retention, no enhanced monitoring

resource "aws_db_subnet_group" "main" {
  name       = "main-db-subnet-group"
  subnet_ids = [aws_subnet.private.id]

  tags = {
    Name = "Main DB subnet group"
  }
}

resource "aws_db_instance" "postgres" {
  identifier     = "web-app-db"
  engine         = "postgres"
  engine_version = "14.7"
  instance_class = "db.t3.micro"

  allocated_storage = 20
  storage_type      = "gp2"

  db_name  = "webapp"
  username = "admin"
  password = "changeme123" # Hardcoded password - security issue!

  db_subnet_group_name = aws_db_subnet_group.main.name

  publicly_accessible = true # Security issue!
  skip_final_snapshot = true

  backup_retention_period = 0 # No backups!

  tags = {
    Name = "Web App Database"
  }
}

# Missing configurations:
# - Storage encryption
# - Automated backups
# - Enhanced monitoring
# - Performance Insights
# - IAM authentication
