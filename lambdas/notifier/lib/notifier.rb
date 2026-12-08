# frozen_string_literal: true

require 'json'
require 'net/http'
require 'uri'

# Turns pipeline events and rule matches into short Discord messages.
class Notifier
  MAX_FIELD = 120
  PIPELINE_STATES = {
    'STARTED' => 'started testing a candidate rule',
    'SUCCEEDED' => 'shipped a new ruleset',
    'FAILED' => 'failed or was rejected',
    'CANCELED' => 'was canceled'
  }.freeze

  def self.from_env
    require 'aws-sdk-secretsmanager'
    url = Aws::SecretsManager::Client.new
                                     .get_secret_value(secret_id: ENV.fetch('DISCORD_WEBHOOK_SECRET_ID'))
                                     .secret_string.strip
    new(webhook_url: url, region: ENV.fetch('AWS_REGION', 'us-east-1'), repo: ENV.fetch('GITHUB_REPO'))
  end

  def initialize(webhook_url:, region:, repo:, post: nil)
    @webhook_url = webhook_url
    @region = region
    @repo = repo
    @post = post || method(:deliver)
  end

  # Returns how many messages were sent.
  def handle(event)
    messages = if event['Records']
                 event['Records'].filter_map { |record| match_message(record) }
               else
                 [pipeline_message(event)].compact
               end
    messages.each { |message| @post.call(message) }
    messages.size
  end

  # Values from scan results derive from an uploaded file's name and content.
  # Keep them short, printable, and unable to form Markdown or mentions.
  def self.clean(value)
    value.to_s.gsub(/[^\x20-\x7e]/, '').gsub(/[`*_~|<>@\[\]()]/, '')[0, MAX_FIELD]
  end

  private

  def match_message(record)
    image = record.dig('dynamodb', 'NewImage') || {}
    return unless image.dig('status', 'S') == 'MATCHED'

    rules = Array(image.dig('matches', 'L')).map { |m| Notifier.clean(m['S']) }.first(5)
    <<~TEXT.strip
      **Rule match**
      Rules: #{rules.join(', ')}
      SHA-256: `#{Notifier.clean(image.dig('sha256', 'S'))}`
      Object: `#{Notifier.clean(image.dig('s3_key', 'S'))}`
    TEXT
  end

  def pipeline_message(event)
    detail = event['detail'] || {}
    pipeline = Notifier.clean(detail['pipeline'])
    console = "https://#{@region}.console.aws.amazon.com/codesuite/codepipeline/pipelines/#{pipeline}/view"

    case event['detail-type']
    when 'CodePipeline Action Execution State Change'
      return unless detail.dig('type', 'category') == 'Approval' && detail['state'] == 'STARTED'

      "**Approval needed**\nA candidate rule passed its tests and is waiting for review.\n" \
        "Approve or reject: #{console}\nCandidate PRs: https://github.com/#{@repo}/pulls?q=is%3Aopen+label%3Aai-generated"
    when 'CodePipeline Pipeline Execution State Change'
      state = PIPELINE_STATES[detail['state']]
      "**Rules pipeline** #{state}.\n#{console}" if state
    end
  end

  def deliver(message)
    uri = URI(@webhook_url)
    req = Net::HTTP::Post.new(uri)
    req['Content-Type'] = 'application/json'
    # allowed_mentions: nothing in a message may ping anyone.
    req.body = JSON.generate(content: message[0, 1900], allowed_mentions: { parse: [] })
    res = Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 5, read_timeout: 10) do |http|
      http.request(req)
    end
    raise "Discord returned #{res.code}" unless res.is_a?(Net::HTTPSuccess)
  end
end
