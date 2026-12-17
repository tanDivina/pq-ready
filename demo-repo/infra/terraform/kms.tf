# Customer-managed keys for Harbor Pay production (eu-west-1).

resource "aws_kms_key" "card_vault_wrap" {
  description              = "Wraps card-token data keys for the payments vault"
  customer_master_key_spec = "RSA_2048"
  key_usage                = "ENCRYPT_DECRYPT"
  deletion_window_in_days  = 30
  enable_key_rotation      = false

  tags = {
    service = "payments-service"
    data    = "pci"
  }
}

resource "aws_kms_key" "ledger_attestation" {
  description              = "Signs daily ledger close attestations"
  customer_master_key_spec = "ECC_NIST_P256"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 30

  tags = {
    service = "ledger"
  }
}

resource "aws_kms_key" "logs" {
  description             = "Encrypts CloudWatch log groups"
  key_usage               = "ENCRYPT_DECRYPT"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_kms_alias" "card_vault_wrap" {
  name          = "alias/harbor/card-vault-wrap"
  target_key_id = aws_kms_key.card_vault_wrap.key_id
}
