# SAFE: SSH ingress restricted to the private VPC range only.
resource "aws_security_group" "ssh" {
  name = "benchmark-safe-ssh"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
