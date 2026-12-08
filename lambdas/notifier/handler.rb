# frozen_string_literal: true

# Oxblood notifier Lambda. Posts to Discord when:
#   - a scan matches a rule (results table stream, filtered to MATCHED)
#   - the rules pipeline changes state or is waiting for approval (EventBridge)

require_relative 'lib/notifier'

def handler(event:, context:) # rubocop:disable Lint/UnusedMethodArgument
  @notifier ||= Notifier.from_env
  sent = @notifier.handle(event)
  puts JSON.generate(sent: sent)
  { 'sent' => sent }
end
