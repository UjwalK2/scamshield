import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeSms,
  buildHighlightSegments,
  normalizeSms,
  parseCliOutput,
} from './scamshield';

test('normalizes leetspeak obfuscated scam words to lowercase ASCII', () => {
  const { leet } = normalizeSms('Your @ccount is $u$p3nd3d! Enter 0tp & p4$$w0rd');
  assert.equal(leet, 'your account is suspended! enter otp & password');
});

test('prevents false positives via word-boundary checks', () => {
  const res = analyzeSms('Your Amazon shipping opinion is appreciated today.');
  assert.equal(res.score, 0);
  assert.equal(res.tier, 'LOW');
  assert.equal(res.hits.length, 0);
});

test('detects 24 hours despite 4->a leetspeak mapping and caps score at 100', () => {
  const msg =
    'URGENT: Dear customer your SBI KYC is pending & account will be BLOCKED in 24 hours! Click here http://bit.ly/sbi-kyc-updt and enter your 0TP & CVV immediately!!!';
  const res = analyzeSms(msg);
  assert.equal(res.score, 100);
  assert.equal(res.tier, 'HIGH');
  assert.ok(res.hits.some((h) => h.keyword === '24 hours'));
  assert.ok(res.hits.some((h) => h.keyword === 'otp'));
  assert.ok(res.hits.some((h) => h.keyword === 'cvv'));
  assert.ok(res.hits.some((h) => h.category === 'Formatting'));
});

test('classifies borderline marketing message as MEDIUM risk', () => {
  const msg =
    'FLASH SALE! 50% OFF today only! Click here to claim your reward before offer expires — ACT NOW!!';
  const res = analyzeSms(msg);
  assert.equal(res.score, 50);
  assert.equal(res.tier, 'MEDIUM');
});

test('parses C binary stdout cleanly after stripping ANSI codes', () => {
  const mockStdout = [
    '\x1b[1m=== ScamShield: Offline SMS Phishing Detector ===\x1b[0m',
    '\x1b[2mNormalized: final notice: electricity cut\x1b[0m',
    '\x1b[1mTriggered Rules:\x1b[0m',
    '  [KYC/Threat] +30 pts (electricity cut) - Classic utility disconnection scam threat',
    '  [Urgency] +20 pts (final notice) - Simulates final legal/billing warning',
    '',
    '\x1b[1mRisk Score: \x1b[0m\x1b[1;31m50 / 100  [MEDIUM RISK]\x1b[0m',
    '\x1b[36mAdvice:     Proceed with caution.\x1b[0m',
  ].join('\n');

  const parsed = parseCliOutput('Final notice: electricity cut', mockStdout);
  assert.equal(parsed.engine, 'c-binary');
  assert.equal(parsed.score, 50);
  assert.equal(parsed.tier, 'MEDIUM');
  assert.equal(parsed.hits.length, 2);
  assert.equal(parsed.hits[0].keyword, 'electricity cut');
});

test('builds non-overlapping highlight segments for obfuscated triggers', () => {
  const msg = 'Enter your 0TP at bit.ly now';
  const res = analyzeSms(msg);
  const segs = buildHighlightSegments(msg, res.hits);
  const highlighted = segs.filter((s) => s.highlighted).map((s) => s.text);
  assert.deepEqual(highlighted, ['0TP', 'bit.ly']);
});
