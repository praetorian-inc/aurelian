output "subscription_id" {
  value = data.azurerm_client_config.current.subscription_id
}

# Expected CPEs are hand-written literals, never computed from software.Detect.
# Each vendor was reviewed as a real NVD CPE vendor for the product.

output "webapp_id" {
  value = azurerm_linux_web_app.test.id
}

# linuxFxVersion PYTHON|3.11: python is shipped under three live vendors.
output "expected_webapp_cpes" {
  value = [
    "cpe:2.3:a:microsoft:python:3.11:*:*:*:*:*:*:*",
    "cpe:2.3:a:python:python:3.11:*:*:*:*:*:*:*",
    "cpe:2.3:a:python_software_foundation:python:3.11:*:*:*:*:*:*:*",
  ]
}

output "postgres_server_id" {
  value = azurerm_postgresql_flexible_server.test.id
}

# version "16": postgresql under two live vendors.
output "expected_postgres_cpes" {
  value = [
    "cpe:2.3:a:anynines:postgresql:16:*:*:*:*:*:*:*",
    "cpe:2.3:a:postgresql:postgresql:16:*:*:*:*:*:*:*",
  ]
}
