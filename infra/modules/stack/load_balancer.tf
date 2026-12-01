# The target group always exists, so the service and the alarms keep one stable reference.
# The load balancer, its listener and the rule exist only while the stack runs.

resource "aws_lb_target_group" "frontend" {
  name             = "${local.name}-frontend"
  target_type      = "ip"
  vpc_id           = aws_vpc.main.id
  protocol         = "HTTP"
  protocol_version = "HTTP1"
  port             = 8080

  # Longer than the 120-second request limit of CloudFront and Gunicorn, so that a contest
  # download finishes before ECS stops a replaced task.
  deregistration_delay = 130

  # nginx answers / from a static file. A check through Gunicorn would fail on
  # ALLOWED_HOSTS and whenever both workers are busy with a download.
  health_check {
    enabled             = true
    protocol            = "HTTP"
    port                = "traffic-port"
    path                = "/"
    matcher             = "200"
    interval            = 15
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }
}

resource "aws_lb" "main" {
  count = var.running ? 1 : 0

  name               = local.name
  load_balancer_type = "application"
  internal           = false
  ip_address_type    = "ipv4"
  subnets            = aws_subnet.public[*].id
  security_groups    = [aws_security_group.alb.id]

  # Longer than CloudFront's 120-second origin timeout; nginx keeps idle connections longer
  # still, so the load balancer never reuses a connection that nginx has closed.
  idle_timeout = 130

  preserve_host_header       = true
  drop_invalid_header_fields = true
  # CloudFront, the load balancer and nginx each append to X-Forwarded-For, which
  # ROLA_NUM_PROXIES = 3 relies on.
  xff_header_processing_mode = "append"

  # Access logs stay off: they record full request URLs, which can carry tokens.
  enable_deletion_protection = var.alb_deletion_protection

  # ELB refuses an internet-facing load balancer in a VPC without an attached gateway, and
  # nothing else orders the two in a stack whose first apply already runs.
  depends_on = [aws_internet_gateway.main]
}

resource "aws_lb_listener" "https" {
  count = var.running ? 1 : 0

  load_balancer_arn = aws_lb.main[0].arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-2021-06"
  certificate_arn   = aws_acm_certificate_validation.origin.certificate_arn

  # A request that does not carry the origin secret did not come through CloudFront.
  default_action {
    type = "fixed-response"

    fixed_response {
      content_type = "text/plain"
      message_body = "Forbidden"
      status_code  = "403"
    }
  }

  # ACM renews a certificate only while a service uses it, so the certificate of a stack that
  # was off for months can have expired, which no plan would otherwise show. not_after is empty
  # until the certificate has been issued, which timecmp rejects; that case passes.
  lifecycle {
    precondition {
      condition     = try(timecmp(aws_acm_certificate.origin.not_after, plantimestamp()) > 0, true)
      error_message = "The load balancer's certificate has expired, because ACM does not renew a certificate that nothing uses. Apply again with -replace=module.stack.aws_acm_certificate.origin."
    }
  }
}

resource "aws_lb_listener_rule" "origin_verified" {
  count = var.running ? 1 : 0

  listener_arn = aws_lb_listener.https[0].arn
  priority     = 1

  # Every generation of the secret is accepted, so that a rotation can add the new one here
  # before CloudFront starts sending it.
  condition {
    http_header {
      http_header_name = "X-Origin-Verify"
      values           = [for secret in random_password.origin : secret.result]
    }
  }

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.frontend.arn
  }
}
