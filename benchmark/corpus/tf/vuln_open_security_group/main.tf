# VULN: SSH ingress open to the whole internet (0.0.0.0/0).
resource "aws_security_group" "ssh" {
  name = "benchmark-vuln-ssh"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
