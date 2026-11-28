data "aws_region" "current" {
  lifecycle {
    postcondition {
      condition     = self.region == local.region
      error_message = "The stack must be applied in ${local.region}, where the account root creates the registry and the SES identity."
    }
  }
}

data "aws_availability_zones" "available" {
  state = "available"

  # Local Zones and Wavelength Zones need an opt-in and offer neither RDS nor Fargate.
  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

# The addresses CloudFront connects to origins from. Its weight against the security group
# rule quota is 55 of 60, so the load balancer group can hold only this one inbound rule.
data "aws_ec2_managed_prefix_list" "cloudfront" {
  name = "com.amazonaws.global.cloudfront.origin-facing"
}
