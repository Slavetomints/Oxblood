# frozen_string_literal: true

RSpec.describe Notifier do
  let(:sent) { [] }
  let(:notifier) do
    described_class.new(webhook_url: 'https://discord.test/hook', region: 'us-east-1',
                        repo: 'o/r', post: ->(message) { sent << message })
  end

  def stream_record(status:, key: 'sample.exe')
    { 'dynamodb' => { 'NewImage' => {
      'status' => { 'S' => status }, 'sha256' => { 'S' => 'ab' * 32 }, 's3_key' => { 'S' => key },
      'matches' => { 'L' => [{ 'S' => 'CandidateVelvetHeron' }] }
    } } }
  end

  def pipeline_event(type, detail)
    { 'detail-type' => type, 'detail' => { 'pipeline' => 'oxblood-rules' }.merge(detail) }
  end

  it 'announces a rule match' do
    expect(notifier.handle('Records' => [stream_record(status: 'MATCHED')])).to eq(1)
    expect(sent.first).to include('Rule match', 'CandidateVelvetHeron', 'ab' * 32)
  end

  it 'ignores results that did not match' do
    expect(notifier.handle('Records' => [stream_record(status: 'UNMATCHED')])).to eq(0)
    expect(sent).to be_empty
  end

  it 'strips Markdown and mentions from attacker-controlled object names' do
    notifier.handle('Records' => [stream_record(status: 'MATCHED', key: "@everyone `x` [click](http://evil)\n")])

    expect(sent.first).to include('Object: `everyone x clickhttp://evil`')
  end

  it 'asks for approval with a console link when the approval action starts' do
    event = pipeline_event('CodePipeline Action Execution State Change',
                           'state' => 'STARTED', 'type' => { 'category' => 'Approval' })

    expect(notifier.handle(event)).to eq(1)
    expect(sent.first).to include('Approval needed', 'codepipeline/pipelines/oxblood-rules/view')
  end

  it 'stays quiet for non-approval actions' do
    event = pipeline_event('CodePipeline Action Execution State Change',
                           'state' => 'STARTED', 'type' => { 'category' => 'Build' })

    expect(notifier.handle(event)).to eq(0)
  end

  it 'reports pipeline results' do
    notifier.handle(pipeline_event('CodePipeline Pipeline Execution State Change', 'state' => 'SUCCEEDED'))
    notifier.handle(pipeline_event('CodePipeline Pipeline Execution State Change', 'state' => 'FAILED'))
    notifier.handle(pipeline_event('CodePipeline Pipeline Execution State Change', 'state' => 'RESUMED'))

    expect(sent.size).to eq(2)
    expect(sent[0]).to include('shipped a new ruleset')
    expect(sent[1]).to include('failed or was rejected')
  end
end
