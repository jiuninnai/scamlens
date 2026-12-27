const { test } = require('node:test');
const assert = require('node:assert');
const { analyze, SAMPLES } = require('../app.js');

test('fake bank SMS is high risk', () => {
  const r = analyze(SAMPLES.scam);
  assert.strictEqual(r.level, 'high');
  assert.ok(r.score >= 55);
  assert.ok(r.hits.some(h => h.id === 'credential'));
});
test('prize scam is high risk', () => {
  const r = analyze(SAMPLES.prize);
  assert.strictEqual(r.level, 'high');
});
test('safe family message is minimal', () => {
  const r = analyze(SAMPLES.safe);
  assert.strictEqual(r.level, 'minimal');
  assert.strictEqual(r.score, 0);
});
test('urgency alone is low/medium, not high', () => {
  const r = analyze('Urgent: meeting moved to 3pm, please reply immediately.');
  assert.ok(r.score < 55);
});
test('empty input scores 0', () => {
  assert.strictEqual(analyze('').score, 0);
});
test('score is capped at 100', () => {
  const r = analyze('URGENT bank security: transfer bitcoin now, send password and verification code, you won guaranteed profit, do not tell anyone http://x.top/a 点击链接 转账 验证码 恭喜中奖');
  assert.ok(r.score <= 100);
});
