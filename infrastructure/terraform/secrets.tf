locals {
  shared_secret_names = ["JUICE_SHOP_JWT_PRIVATE_KEY", "JUICE_SHOP_HMAC_SECRET", "JUICE_SHOP_DELUXE_TOKEN_SECRET"]
}

resource "tls_private_key" "jwt" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "random_password" "hmac_secret" {
  length  = 64
  special = false
}

resource "random_password" "deluxe_token_secret" {
  length  = 64
  special = false
}

resource "aws_secretsmanager_secret" "app" {
  name_prefix = "${var.project_name}-app-secrets-"

  tags = {
    Project     = var.project_name
    Environment = var.environment
  }
}

resource "aws_secretsmanager_secret_version" "app" {
  secret_id = aws_secretsmanager_secret.app.id
  secret_string = jsonencode({
    JUICE_SHOP_JWT_PRIVATE_KEY     = tls_private_key.jwt.private_key_pem
    JUICE_SHOP_HMAC_SECRET         = random_password.hmac_secret.result
    JUICE_SHOP_DELUXE_TOKEN_SECRET = random_password.deluxe_token_secret.result
  })
}

resource "aws_iam_role_policy" "ecs_execution_secrets" {
  name = "${var.project_name}-ecs-execution-secrets"
  role = aws_iam_role.ecs_execution.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action   = "secretsmanager:GetSecretValue"
        Effect   = "Allow"
        Resource = aws_secretsmanager_secret.app.arn
      }
    ]
  })
}
