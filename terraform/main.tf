/**
 * Defence-Grade EKS Cluster — Hardened Terraform Configuration
 * NIST 800-53 / CIS Kubernetes Benchmark aligned
 */

terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
  backend "s3" {
    bucket         = "defence-platform-tfstate"
    key            = "eks/terraform.tfstate"
    region         = "eu-west-2"
    dynamodb_table = "defence-platform-tfstate-lock"
    encrypt        = true
    kms_key_id     = "alias/defence-platform-tfstate"
  }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = {
      Environment    = var.environment
      Project        = "defence-platform"
      ManagedBy      = "terraform"
      Classification = "OFFICIAL"
      CostCentre     = var.cost_centre
      Team           = "platform-engineering"
    }
  }
}

# ---------------------------------------------------------------------------
# VPC
# ---------------------------------------------------------------------------
module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "~> 5.0"

  name = "${var.cluster_name}-vpc"
  cidr = var.vpc_cidr

  azs             = var.availability_zones
  private_subnets = var.private_subnet_cidrs
  public_subnets  = var.public_subnet_cidrs

  enable_nat_gateway     = true
  single_nat_gateway     = false  # HA: one per AZ
  enable_vpn_gateway     = false
  enable_dns_hostnames   = true
  enable_dns_support     = true

  # VPC Flow Logs — NIST AU-2, AU-12
  enable_flow_log                      = true
  create_flow_log_cloudwatch_iam_role  = true
  create_flow_log_cloudwatch_log_group = true
  flow_log_cloudwatch_log_group_retention_in_days = 365

  private_subnet_tags = {
    "kubernetes.io/cluster/${var.cluster_name}" = "shared"
    "kubernetes.io/role/internal-elb"           = "1"
  }
  public_subnet_tags = {
    "kubernetes.io/cluster/${var.cluster_name}" = "shared"
    "kubernetes.io/role/elb"                    = "1"
  }
}

# ---------------------------------------------------------------------------
# KMS Key for EKS secrets encryption — NIST SC-28, IA-5
# ---------------------------------------------------------------------------
resource "aws_kms_key" "eks_secrets" {
  description             = "${var.cluster_name} EKS secrets encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true  # NIST SC-12, SC-28

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableRootAccess"
        Effect = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "AllowEKS"
        Effect = "Allow"
        Principal = { Service = "eks.amazonaws.com" }
        Action   = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_kms_alias" "eks_secrets" {
  name          = "alias/${var.cluster_name}-eks-secrets"
  target_key_id = aws_kms_key.eks_secrets.key_id
}

# ---------------------------------------------------------------------------
# EKS Cluster — CIS hardened configuration
# ---------------------------------------------------------------------------
module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "~> 20.0"

  cluster_name    = var.cluster_name
  cluster_version = var.kubernetes_version

  vpc_id                   = module.vpc.vpc_id
  subnet_ids               = module.vpc.private_subnets
  control_plane_subnet_ids = module.vpc.private_subnets

  # CIS 1.2.1 — API server not publicly accessible
  cluster_endpoint_public_access  = false
  cluster_endpoint_private_access = true

  # NIST SC-28 — Encrypt secrets at rest
  cluster_encryption_config = {
    provider_key_arn = aws_kms_key.eks_secrets.arn
    resources        = ["secrets"]
  }

  # NIST AU-2 — Enable control plane logging
  cluster_enabled_log_types = ["api", "audit", "authenticator", "controllerManager", "scheduler"]

  # NIST CM-7 — Minimal node configuration
  eks_managed_node_groups = {
    defence_nodes = {
      name           = "${var.cluster_name}-ng"
      instance_types = var.node_instance_types
      min_size       = var.min_node_count
      max_size       = var.max_node_count
      desired_size   = var.desired_node_count

      # Use latest EKS-optimized AMI (hardened)
      ami_type       = "AL2_x86_64"
      capacity_type  = "ON_DEMAND"  # No spot for defence workloads

      disk_size = 50

      # NIST CM-7 — IMDSv2 required, disable unneeded metadata
      metadata_options = {
        http_endpoint               = "enabled"
        http_tokens                 = "required"   # IMDSv2 — NIST SC-18
        http_put_response_hop_limit = 1
        instance_metadata_tags      = "disabled"
      }

      labels = {
        role         = "defence-workload"
        environment  = var.environment
      }

      taints = []

      update_config = {
        max_unavailable_percentage = 25
      }
    }
  }

  # NIST AC-3 — Cluster-level RBAC
  access_entries = {}

  # NIST CM-2 — Required add-ons for baseline security
  cluster_addons = {
    coredns = {
      most_recent = true
    }
    kube-proxy = {
      most_recent = true
    }
    vpc-cni = {
      most_recent    = true
      before_compute = true
    }
    aws-ebs-csi-driver = {
      most_recent = true
    }
    eks-pod-identity-agent = {
      most_recent = true
    }
  }
}

# ---------------------------------------------------------------------------
# Data sources
# ---------------------------------------------------------------------------
data "aws_caller_identity" "current" {}

# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------
output "cluster_name" {
  value       = module.eks.cluster_name
  description = "EKS cluster name"
}

output "cluster_endpoint" {
  value       = module.eks.cluster_endpoint
  description = "EKS cluster API endpoint"
  sensitive   = true
}

output "cluster_certificate_authority_data" {
  value       = module.eks.cluster_certificate_authority_data
  description = "EKS cluster CA data"
  sensitive   = true
}

output "kms_key_arn" {
  value       = aws_kms_key.eks_secrets.arn
  description = "KMS key ARN for EKS secrets encryption"
}
