locals {
  web_assets = {
    "index.html" = "text/html; charset=utf-8"
    "app.js"     = "text/javascript; charset=utf-8"
    "i18n.js"    = "text/javascript; charset=utf-8"
    "charts.js"  = "text/javascript; charset=utf-8"
    "styles.css" = "text/css; charset=utf-8"
    # The backups section of the settings, the same in every module.
    "backups.js"  = "text/javascript; charset=utf-8"
    "backups.css" = "text/css; charset=utf-8"
    # The loading indicator and the first screen, the same in every module.
    "loading.js"  = "text/javascript; charset=utf-8"
    "loading.css" = "text/css; charset=utf-8"
    "favicon.svg" = "image/svg+xml"
  }
}

resource "aws_s3_object" "web" {
  for_each = local.web_assets

  bucket        = aws_s3_bucket.web.id
  key           = each.key
  source        = "${path.module}/web/${each.key}"
  etag          = filemd5("${path.module}/web/${each.key}")
  content_type  = each.value
  cache_control = each.key == "favicon.svg" ? "public, max-age=86400" : "no-cache"
}

resource "aws_s3_object" "config" {
  bucket        = aws_s3_bucket.web.id
  key           = "config.js"
  content_type  = "text/javascript; charset=utf-8"
  cache_control = "no-cache"
  content = templatefile("${path.module}/web/config.js.tftpl", {
    # The settings show the backups (site-backup.tf) where they are on, and in
    # the demo, turned off.
    backup = jsonencode(local.site_backup)
    # What the backups hold, for the settings; the demo shows them too.
    backup_contents = jsonencode({ table = true, users = true, files = keys(local.site_backup_files), ssm = "/${local.name}/" })
    region          = local.region
    user_pool_id    = aws_cognito_user_pool.main.id
    client_id       = aws_cognito_user_pool_client.web.id
    auth_domain     = local.sso ? var.sso_domain_name : ""
    sso_provider    = local.sso ? local.sso_provider : ""
    issuer          = jsonencode(var.totp_issuer)
    # The demo publishes its sign-in on the sign-in screen; nothing else is.
    demo = jsonencode(var.demo ? {
      email    = var.admin_email
      password = var.admin_password
      reset    = var.reset_delay_hours
    } : null)
  })
}
