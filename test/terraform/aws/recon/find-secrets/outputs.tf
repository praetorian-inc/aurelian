output "prefix" {
  value = local.prefix
}

output "instance_id" {
  value = aws_instance.with_secret.id
}

output "function_name" {
  value = aws_lambda_function.with_secret.function_name
}

output "function_arn" {
  value = aws_lambda_function.with_secret.arn
}

output "stack_name" {
  value = aws_cloudformation_stack.with_secret.name
}

output "log_group_name" {
  value = aws_cloudwatch_log_group.with_secret.name
}

output "log_stream_name" {
  value = aws_cloudwatch_log_stream.with_secret.name
}

output "log_event_message" {
  value = "AWS_ACCESS_KEY_ID=${local.fake_aws_key} AWS_SECRET_ACCESS_KEY=${local.fake_aws_secret}"
}

output "task_definition_arn" {
  value = aws_ecs_task_definition.with_secret.arn
}

output "ssm_document_name" {
  value = aws_ssm_document.with_secret.name
}

output "state_machine_arn" {
  value = aws_sfn_state_machine.with_secret.arn
}

output "ssm_parameter_name" {
  value = aws_ssm_parameter.string_with_secret.name
}

output "ssm_parameter_arn" {
  value = aws_ssm_parameter.string_with_secret.arn
}

output "ssm_securestring_name" {
  value = aws_ssm_parameter.securestring_no_scan.name
}

output "ssm_versioned_document_name" {
  value = aws_ssm_document.versioned.name
}

output "ssm_versioned_document_arn" {
  value = aws_ssm_document.versioned.arn
}

# Guard targets find-secrets per resource by ARN, and passes logs-since only
# for AWS::Logs::LogGroup. The by-ARN tests need the ARN, not just the name.
output "log_group_arn" {
  value = aws_cloudwatch_log_group.with_secret.arn
}
