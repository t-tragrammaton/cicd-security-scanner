# sample Terraform file with intentional security issues for testing

resource "aws_s3_bucket" "data" {
  bucket = "my-data-bucket"
  acl    = "public-read"
}

resource "aws_security_group" "web" {
  name = "web-sg"

  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "main" {
  identifier        = "main-db"
  engine            = "mysql"
  instance_class    = "db.t3.micro"
  storage_encrypted = false
  publicly_accessible = true
  skip_final_snapshot = true
  password          = "supersecretpassword123"
}

resource "aws_iam_policy" "admin" {
  policy = jsonencode({
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}