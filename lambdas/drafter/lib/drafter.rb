# frozen_string_literal: true

require 'json'
require_relative 'drafter/prompt'
require_relative 'drafter/rule_check'
require_relative 'drafter/bedrock'
require_relative 'drafter/github'

# Turns one UNMATCHED scan result into a pull request with a candidate rule.
class Drafter
  SHORT_SHA = 12

  def self.from_env
    require 'aws-sdk-secretsmanager'
    token = Aws::SecretsManager::Client.new
                                       .get_secret_value(secret_id: ENV.fetch('GITHUB_TOKEN_SECRET_ID'))
                                       .secret_string.strip
    new(
      bedrock: Bedrock.new(model_id: ENV.fetch('BEDROCK_MODEL_ID')),
      github: GitHub.new(repo: ENV.fetch('GITHUB_REPO'), token: token,
                         base: ENV.fetch('BASE_BRANCH', 'main'))
    )
  end

  def initialize(bedrock:, github:)
    @bedrock = bedrock
    @github = github
  end

  # Returns a small hash describing what happened, for the logs.
  def process(record)
    image = record.dig('dynamodb', 'NewImage') || {}
    sha256 = image.dig('sha256', 'S').to_s
    return { skipped: 'no sha256' } unless sha256.match?(/\A[0-9a-f]{64}\z/)

    short = sha256[0, SHORT_SHA]
    branch = "candidate/#{short}"
    # One draft per sample, ever. A re-upload or a stream retry after the PR
    # exists must not burn another Bedrock call or open a second PR.
    return { sha256: sha256, skipped: 'branch exists' } if @github.branch?(branch)

    features = JSON.parse(image.dig('features', 'S') || '{}')
    draft = @bedrock.draft(Prompt.system, Prompt.user(features))
    problems = RuleCheck.problems(draft[:rule])
    return { sha256: sha256, skipped: 'rejected draft', problems: problems } unless problems.empty?

    url = @github.open_pr(
      branch: branch,
      path: "rules/candidates/#{short}.yar",
      content: "#{draft[:rule].strip}\n",
      title: "Candidate rule for #{short}",
      body: pr_body(sha256, features, draft[:rationale])
    )
    { sha256: sha256, pr: url }
  end

  private

  def pr_body(sha256, features, rationale)
    <<~BODY
      Drafted by the Oxblood drafter from extracted features. The model never saw the sample.

      | | |
      | --- | --- |
      | SHA-256 | `#{sha256}` |
      | Size | #{features['size'].to_i} bytes |
      | Type | #{Prompt.plain(features['file_type'], 16)} |

      ### Model rationale (untrusted, read critically)

      #{Prompt.quote(rationale)}

      This rule is AI-generated. It must pass the rules pipeline and a human review before it ships.
    BODY
  end
end
