# frozen_string_literal: true

require 'json'
require 'net/http'
require 'uri'

class Drafter
  # Minimal GitHub REST client: just enough to push one file to a new branch
  # and open a labelled PR. The token can write branches and PRs; branch
  # protection is what keeps it out of main.
  class GitHub
    API = 'https://api.github.com'
    LABEL = 'ai-generated'

    class Error < StandardError; end

    def initialize(repo:, token:, base: 'main', http: nil)
      @repo = repo
      @token = token
      @base = base
      @http = http || method(:request)
    end

    def branch?(branch)
      status, = @http.call(:get, "/repos/#{@repo}/git/ref/heads/#{branch}", nil)
      return true if status == 200
      return false if status == 404

      raise Error, "branch lookup returned #{status}"
    end

    # Returns the PR's HTML URL.
    def open_pr(branch:, path:, content:, title:, body:)
      base_sha = call(:get, "/repos/#{@repo}/git/ref/heads/#{@base}").dig('object', 'sha')
      call(:post, "/repos/#{@repo}/git/refs", ref: "refs/heads/#{branch}", sha: base_sha)
      call(:put, "/repos/#{@repo}/contents/#{path}",
           message: title, branch: branch, content: [content].pack('m0'))
      pr = call(:post, "/repos/#{@repo}/pulls", title: title, head: branch, base: @base, body: body)
      call(:post, "/repos/#{@repo}/issues/#{pr['number']}/labels", labels: [LABEL])
      pr['html_url']
    end

    private

    def call(verb, path, payload = nil)
      status, body = @http.call(verb, path, payload)
      raise Error, "#{verb.upcase} #{path} returned #{status}" unless (200..299).cover?(status)

      body
    end

    def request(verb, path, payload)
      uri = URI("#{API}#{path}")
      req = Net::HTTP.const_get(verb.capitalize).new(uri)
      req['Authorization'] = "Bearer #{@token}"
      req['Accept'] = 'application/vnd.github+json'
      req['X-GitHub-Api-Version'] = '2022-11-28'
      req['User-Agent'] = 'oxblood-drafter'
      req.body = JSON.generate(payload) if payload
      res = Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 5, read_timeout: 20) do |http|
        http.request(req)
      end
      [res.code.to_i, res.body.to_s.empty? ? {} : JSON.parse(res.body)]
    end
  end
end
