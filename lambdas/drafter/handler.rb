# frozen_string_literal: true

# Oxblood drafter Lambda.
#
# Woken by the results table stream, filtered to status = UNMATCHED. For each
# sample it asks Bedrock for a candidate YARA-X rule (from extracted features,
# never sample bytes) and opens a pull request with it.

require_relative 'lib/drafter'

def handler(event:, context:) # rubocop:disable Lint/UnusedMethodArgument
  @drafter ||= Drafter.from_env
  results = event.fetch('Records', []).map { |record| @drafter.process(record) }
  puts JSON.generate(results: results)
  { 'results' => results }
end
