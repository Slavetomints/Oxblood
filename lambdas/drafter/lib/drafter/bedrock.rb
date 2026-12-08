# frozen_string_literal: true

class Drafter
  # Bedrock Converse call. The model must answer through a tool call, so the
  # rule and rationale arrive as structured fields instead of free text.
  class Bedrock
    TOOL = 'submit_rule'
    MAX_TOKENS = 2000

    TOOL_CONFIG = {
      tools: [{
        tool_spec: {
          name: TOOL,
          description: 'Submit the finished YARA-X rule and the rationale for the reviewer.',
          input_schema: {
            json: {
              type: 'object',
              properties: {
                rule: { type: 'string', description: 'Complete YARA-X rule source.' },
                rationale: { type: 'string', description: 'Plain-English reasoning for a human reviewer.' }
              },
              required: %w[rule rationale]
            }
          }
        }
      }],
      tool_choice: { tool: { name: TOOL } }
    }.freeze

    def initialize(model_id:, client: nil)
      @model_id = model_id
      @client = client
    end

    # Returns { rule: String, rationale: String }.
    def draft(system, user)
      response = client.converse(
        model_id: @model_id,
        system: [{ text: system }],
        messages: [{ role: 'user', content: [{ text: user }] }],
        # Always bound output: an unset limit reserves the model maximum.
        inference_config: { max_tokens: MAX_TOKENS },
        tool_config: TOOL_CONFIG
      )
      block = response.output.message.content.find { |c| c.tool_use&.name == TOOL }
      raise 'model did not call submit_rule' unless block

      input = block.tool_use.input
      { rule: input['rule'].to_s, rationale: input['rationale'].to_s }
    end

    private

    def client
      @client ||= begin
        require 'aws-sdk-bedrockruntime'
        Aws::BedrockRuntime::Client.new(retry_mode: 'adaptive', max_attempts: 4)
      end
    end
  end
end
