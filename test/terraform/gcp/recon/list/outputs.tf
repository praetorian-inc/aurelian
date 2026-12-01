output "project_id" {
  value = data.google_project.current.project_id
}

output "public_bucket_name" {
  value = google_storage_bucket.public.name
}

output "private_bucket_name" {
  value = google_storage_bucket.private.name
}

output "instance_name" {
  value = google_compute_instance.test.name
}

output "instance_zone" {
  value = google_compute_instance.test.zone
}

output "sql_instance_name" {
  value = google_sql_database_instance.test.name
}

output "dns_zone_name" {
  value = google_dns_managed_zone.test.name
}

output "function_name" {
  value = google_cloudfunctions_function.public.name
}

output "cloud_run_public_name" {
  value = google_cloud_run_v2_service.public.name
}

output "cloud_run_private_name" {
  value = google_cloud_run_v2_service.private.name
}

output "global_address_name" {
  value = google_compute_global_address.test.name
}

output "regional_address_name" {
  value = google_compute_address.test.name
}

output "regional_forwarding_rule_name" {
  value = google_compute_forwarding_rule.test.name
}

output "private_instance_name" {
  value = google_compute_instance.private.name
}

output "private_dns_zone_name" {
  value = google_dns_managed_zone.private.name
}

output "prefix" {
  value = local.prefix
}

# Technology-emission expectations. These are hand-written literals, never
# computed: a test that derived them from software.Detect would compare the
# system to itself and pass regardless of what it emitted. Each list was
# produced by running Detect once during authoring and reviewing every vendor
# against the CPE dictionary.

# databaseVersion=POSTGRES_15. The minor is unknown, so two live vendors each
# get the major-only version and both are emitted.
output "expected_sql_cpes" {
  value = [
    "cpe:2.3:a:anynines:postgresql:15:*:*:*:*:*:*:*",
    "cpe:2.3:a:postgresql:postgresql:15:*:*:*:*:*:*:*",
  ]
}

# runtime=python312 decodes to 3.12; three vendors ship a "python" product.
output "expected_function_cpes" {
  value = [
    "cpe:2.3:a:microsoft:python:3.12:*:*:*:*:*:*:*",
    "cpe:2.3:a:python:python:3.12:*:*:*:*:*:*:*",
    "cpe:2.3:a:python_software_foundation:python:3.12:*:*:*:*:*:*:*",
  ]
}
