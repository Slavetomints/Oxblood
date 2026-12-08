# frozen_string_literal: true

class Drafter
  # Cheap sanity checks before anything is pushed. This is not the security
  # boundary: the rules pipeline compiles, lints, and tests every candidate.
  # It only stops obviously broken or hostile output from becoming a PR.
  module RuleCheck
    MAX_BYTES = 16 * 1024
    ALLOWED_IMPORTS = %w[pe math].freeze

    # Each check returns a problem string, or nil when the rule is fine.
    CHECKS = [
      ->(t) { 'empty' if t.strip.empty? },
      ->(t) { 'too large' if t.bytesize > MAX_BYTES },
      ->(t) { 'not printable ASCII' unless t.match?(/\A[\x09\x0a\x0d\x20-\x7e]*\z/) },
      ->(t) { 'must define exactly one rule' unless t.scan(/^\s*(?:private\s+|global\s+)*rule\s+\w+/).size == 1 },
      ->(t) { 'rule name must start with Candidate' unless t.match?(/^\s*rule\s+Candidate[A-Za-z0-9]*\b/) },
      ->(t) { 'include is not allowed' if t.match?(/^\s*include\b/) },
      lambda do |t|
        bad = t.scan(/^\s*import\s+"([^"]*)"/).flatten - ALLOWED_IMPORTS
        "import not allowed: #{bad.join(', ')}" unless bad.empty?
      end
    ].freeze

    module_function

    def problems(rule)
      text = rule.to_s
      CHECKS.filter_map { |check| check.call(text) }
    end
  end
end
