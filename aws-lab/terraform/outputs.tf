output "trail_name" {
  value = aws_cloudtrail.main.name
}

output "trail_bucket" {
  value = aws_s3_bucket.trail.id
}

output "metrics_table" {
  value = aws_dynamodb_table.metrics.name
}

output "alerts_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "playbook_functions" {
  value = { for k, f in aws_lambda_function.playbook : k => f.function_name }
}

output "dlq_url" {
  value = aws_sqs_queue.dlq.id
}
