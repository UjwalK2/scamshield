export type RiskTier = 'LOW' | 'MEDIUM' | 'HIGH';

export type RuleCategory =
  | 'OTP/Credential'
  | 'KYC/Threat'
  | 'Urgency'
  | 'Link/Payment'
  | 'Formatting';

export interface ScamRule {
  keyword: string;
  weight: number;
  category: Exclude<RuleCategory, 'Formatting'>;
  reason: string;
}

export interface TriggerHit {
  category: RuleCategory;
  weight: number;
  keyword: string;
  reason: string;
}

export interface AnalysisResult {
  rawMessage: string;
  normalizedMessage: string;
  score: number;
  tier: RiskTier;
  advice: string;
  hits: TriggerHit[];
  engine: 'c-binary' | 'ts-fallback';
  rawCliOutput: string;
}

export interface SampleMessage {
  id: string;
  label: string;
  summary: string;
  expectedTier: RiskTier;
  text: string;
}

export interface HighlightSegment {
  text: string;
  highlighted: boolean;
  category?: RuleCategory;
}

export const MAX_SMS_LEN = 1024;
export const MAX_SCORE = 100;

export const GCC_COMPILE_COMMAND =
  'gcc -Wall -Wextra -Werror -std=c11 scamshield.c -o scamshield && ./scamshield';

export const SCAM_RULES: readonly ScamRule[] = [
  // OTP / Credential Theft
  { keyword: 'otp', weight: 25, category: 'OTP/Credential', reason: 'Requests or targets a one-time password' },
  { keyword: 'pin', weight: 20, category: 'OTP/Credential', reason: 'Asks for sensitive banking or ATM PIN' },
  { keyword: 'cvv', weight: 30, category: 'OTP/Credential', reason: 'Asks for card security code (CVV)' },
  { keyword: 'password', weight: 25, category: 'OTP/Credential', reason: 'Attempts to harvest account password' },
  { keyword: 'share code', weight: 25, category: 'OTP/Credential', reason: 'Pushes victim to share verification code' },
  // KYC / Account Threats
  { keyword: 'kyc', weight: 20, category: 'KYC/Threat', reason: 'Common KYC verification phishing lure' },
  { keyword: 'suspended', weight: 25, category: 'KYC/Threat', reason: 'Threatens sudden account suspension' },
  { keyword: 'blocked', weight: 25, category: 'KYC/Threat', reason: 'Claims bank card or account is blocked' },
  { keyword: 'deactivated', weight: 25, category: 'KYC/Threat', reason: 'Threatens imminent service deactivation' },
  { keyword: 'electricity cut', weight: 30, category: 'KYC/Threat', reason: 'Classic utility disconnection scam threat' },
  // Urgency Manipulation
  { keyword: 'urgent', weight: 15, category: 'Urgency', reason: 'Uses high-pressure urgency language' },
  { keyword: 'immediately', weight: 15, category: 'Urgency', reason: 'Pressures instant action without verifying' },
  { keyword: '24 hours', weight: 15, category: 'Urgency', reason: 'Sets artificial 24-hour deadline' },
  { keyword: 'final notice', weight: 20, category: 'Urgency', reason: 'Simulates final legal/billing warning' },
  { keyword: 'act now', weight: 15, category: 'Urgency', reason: 'Marketing or scam call-to-action pressure' },
  // Suspicious Links & Payments
  { keyword: 'bit.ly', weight: 25, category: 'Link/Payment', reason: 'Obfuscated short URL hides real destination' },
  { keyword: 'tinyurl', weight: 25, category: 'Link/Payment', reason: 'Shortened URL often used in phishing' },
  { keyword: 'http://', weight: 20, category: 'Link/Payment', reason: 'Insecure unencrypted HTTP link' },
  { keyword: 'click here', weight: 15, category: 'Link/Payment', reason: 'Generic bait urging user to tap a link' },
  { keyword: 'refund', weight: 15, category: 'Link/Payment', reason: 'Fake tax or order refund lure' },
  { keyword: 'lottery', weight: 25, category: 'Link/Payment', reason: 'Unsolicited lottery prize scam' },
  { keyword: 'prize', weight: 20, category: 'Link/Payment', reason: 'Fake giveaway or reward claim' },
  { keyword: 'parcel', weight: 15, category: 'Link/Payment', reason: 'Fake delivery/customs fee phishing lure' },
  { keyword: 'unpaid', weight: 20, category: 'Link/Payment', reason: 'Claims unpaid bill or toll fee' },
];

export const SAMPLE_MESSAGES: readonly SampleMessage[] = [
  {
    id: 'kyc-bank',
    label: 'KYC / Bank Block Scam',
    summary: 'Obfuscated OTP + CVV + shortened HTTP link',
    expectedTier: 'HIGH',
    text: 'URGENT: Dear customer your SBI KYC is pending & account will be BLOCKED in 24 hours! Click here http://bit.ly/sbi-kyc-updt and enter your 0TP & CVV immediately!!!',
  },
  {
    id: 'electricity-cut',
    label: 'Electricity Cut Threat',
    summary: 'Utility cutoff lure + unpaid bill + share code',
    expectedTier: 'HIGH',
    text: 'Final notice: Your electricity cut is scheduled tonight due to unpaid bill. Call +91-9876543210 or share code from SMS to avoid disconnection.',
  },
  {
    id: 'marketing-promo',
    label: 'Borderline Marketing',
    summary: 'Aggressive urgency + click bait without credential theft',
    expectedTier: 'MEDIUM',
    text: 'FLASH SALE! 50% OFF today only! Click here to claim your reward before offer expires — ACT NOW!!',
  },
  {
    id: 'safe-personal',
    label: 'Normal Safe SMS',
    summary: 'Everyday personal text with zero triggers',
    expectedTier: 'LOW',
    text: 'Hey, reaching home in 15 mins. Should I grab dinner on the way?',
  },
];

function isAsciiAlpha(ch: string): boolean {
  if (!ch) return false;
  const code = ch.charCodeAt(0);
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isAsciiUpper(ch: string): boolean {
  if (!ch) return false;
  const code = ch.charCodeAt(0);
  return code >= 65 && code <= 90;
}

export function decodeLeet(ch: string): string {
  switch (ch) {
    case '0':
      return 'o';
    case '1':
      return 'i';
    case '3':
      return 'e';
    case '4':
      return 'a';
    case '5':
      return 's';
    case '@':
      return 'a';
    case '$':
      return 's';
    default:
      return ch.toLowerCase();
  }
}

export function normalizeSms(src: string): { lower: string; leet: string } {
  const truncated = src.slice(0, MAX_SMS_LEN - 1);
  let lower = '';
  let leet = '';
  for (let i = 0; i < truncated.length; i++) {
    const ch = truncated[i];
    lower += ch.toLowerCase();
    leet += decodeLeet(ch);
  }
  return { lower, leet };
}

export function matchesKeyword(text: string, kw: string): boolean {
  const checkBounds = isAsciiAlpha(kw[0]) && isAsciiAlpha(kw[kw.length - 1]);
  let idx = text.indexOf(kw);
  while (idx !== -1) {
    if (!checkBounds) return true;
    const leftOk = idx === 0 || !isAsciiAlpha(text[idx - 1]);
    const rightOk = idx + kw.length >= text.length || !isAsciiAlpha(text[idx + kw.length]);
    if (leftOk && rightOk) return true;
    idx = text.indexOf(kw, idx + 1);
  }
  return false;
}

export function checkFormatting(raw: string): { exclCount: number; capsWords: number } {
  let inWord = false;
  let upperLen = 0;
  let hasLower = false;
  let exclCount = 0;
  let capsWords = 0;

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '!') exclCount++;
    if (isAsciiAlpha(ch)) {
      inWord = true;
      if (isAsciiUpper(ch)) upperLen++;
      else hasLower = true;
    } else if (inWord) {
      if (!hasLower && upperLen >= 3) capsWords++;
      inWord = false;
      upperLen = 0;
      hasLower = false;
    }
  }
  if (inWord && !hasLower && upperLen >= 3) capsWords++;
  return { exclCount, capsWords };
}

export function getTierAndAdvice(score: number): { tier: RiskTier; advice: string } {
  if (score >= 55) {
    return {
      tier: 'HIGH',
      advice: 'Likely scam! Never share OTPs/PINs or tap unknown links. Block & report.',
    };
  }
  if (score >= 25) {
    return {
      tier: 'MEDIUM',
      advice: 'Proceed with caution. Verify sender independently before clicking or paying.',
    };
  }
  return {
    tier: 'LOW',
    advice: 'Looks safe, though always verify unexpected requests via official apps.',
  };
}

export function formatCliReport(result: Omit<AnalysisResult, 'rawCliOutput'>): string {
  const lines: string[] = [
    `Normalized: ${result.normalizedMessage}`,
    'Triggered Rules:',
  ];
  if (result.hits.length === 0) {
    lines.push('  None detected.');
  } else {
    for (const hit of result.hits) {
      lines.push(`  [${hit.category}] +${hit.weight} pts (${hit.keyword}) - ${hit.reason}`);
    }
  }
  lines.push('');
  lines.push(`Risk Score: ${result.score} / 100  [${result.tier} RISK]`);
  lines.push(`Advice:     ${result.advice}`);
  return lines.join('\n');
}

export function analyzeSms(rawMessage: string): AnalysisResult {
  const sanitized = rawMessage.replace(/[\r\n]+/g, ' ').trim();
  const { lower, leet } = normalizeSms(sanitized);
  const { exclCount, capsWords } = checkFormatting(sanitized);

  let score = 0;
  const hits: TriggerHit[] = [];

  for (const rule of SCAM_RULES) {
    if (matchesKeyword(leet, rule.keyword) || matchesKeyword(lower, rule.keyword)) {
      score += rule.weight;
      hits.push({
        category: rule.category,
        weight: rule.weight,
        keyword: rule.keyword,
        reason: rule.reason,
      });
    }
  }

  if (exclCount >= 3) {
    score += 10;
    hits.push({
      category: 'Formatting',
      weight: 10,
      keyword: `${exclCount} '!'`,
      reason: 'Excessive exclamation marks used for pressure',
    });
  }

  if (capsWords >= 2) {
    score += 10;
    hits.push({
      category: 'Formatting',
      weight: 10,
      keyword: `${capsWords} ALL-CAPS`,
      reason: 'Shouting/all-caps urgency pattern',
    });
  }

  const cappedScore = Math.min(score, MAX_SCORE);
  const { tier, advice } = getTierAndAdvice(cappedScore);

  const partial = {
    rawMessage: sanitized,
    normalizedMessage: leet,
    score: cappedScore,
    tier,
    advice,
    hits,
    engine: 'ts-fallback' as const,
  };

  return {
    ...partial,
    rawCliOutput: formatCliReport(partial),
  };
}

export function stripAnsi(text: string): string {
  // eslint-disable-next-line no-control-regex
  return text.replace(/\x1b\[[0-9;]*m/g, '');
}

export function parseCliOutput(rawMessage: string, stdout: string): AnalysisResult {
  const clean = stripAnsi(stdout);
  const lines = clean.split(/\r?\n/);

  let normalizedMessage = '';
  const hits: TriggerHit[] = [];
  let score = 0;
  let tier: RiskTier = 'LOW';
  let advice = '';

  const ruleLinePattern = /^\s+\[([^\]]+)\]\s+\+(\d+)\s+pts\s+\(([^)]+)\)\s+-\s+(.+)$/;
  const scoreLinePattern = /^Risk Score:\s+(\d+)\s+\/\s+100\s+\[(LOW|MEDIUM|HIGH)\s+RISK\]$/;

  for (const line of lines) {
    if (line.startsWith('Normalized: ')) {
      normalizedMessage = line.slice('Normalized: '.length);
    } else if (line.startsWith('Advice:')) {
      advice = line.slice('Advice:'.length).trim();
    } else {
      const ruleMatch = ruleLinePattern.exec(line);
      if (ruleMatch) {
        hits.push({
          category: ruleMatch[1] as RuleCategory,
          weight: Number(ruleMatch[2]),
          keyword: ruleMatch[3],
          reason: ruleMatch[4],
        });
        continue;
      }
      const scoreMatch = scoreLinePattern.exec(line.trim());
      if (scoreMatch) {
        score = Number(scoreMatch[1]);
        tier = scoreMatch[2] as RiskTier;
      }
    }
  }

  const reportLines = lines.filter(
    (l) =>
      !l.startsWith('=== ScamShield') &&
      !l.startsWith('Paste an SMS') &&
      !l.startsWith('SMS > ') &&
      !l.startsWith('Stay safe!') &&
      !l.startsWith('Exiting ScamShield') &&
      !l.startsWith('----')
  );

  return {
    rawMessage,
    normalizedMessage,
    score,
    tier,
    advice,
    hits,
    engine: 'c-binary',
    rawCliOutput: reportLines.join('\n').trim(),
  };
}

export function buildHighlightSegments(rawMessage: string, hits: TriggerHit[]): HighlightSegment[] {
  if (!rawMessage) return [];
  const { lower, leet } = normalizeSms(rawMessage);
  const ranges: Array<{ start: number; end: number; category: RuleCategory }> = [];

  for (const hit of hits) {
    if (hit.category === 'Formatting') continue;
    const kw = hit.keyword;
    const checkBounds = isAsciiAlpha(kw[0]) && isAsciiAlpha(kw[kw.length - 1]);

    for (const source of [leet, lower]) {
      let idx = source.indexOf(kw);
      while (idx !== -1) {
        const leftOk = !checkBounds || idx === 0 || !isAsciiAlpha(source[idx - 1]);
        const rightOk =
          !checkBounds || idx + kw.length >= source.length || !isAsciiAlpha(source[idx + kw.length]);
        if (leftOk && rightOk) {
          ranges.push({ start: idx, end: idx + kw.length, category: hit.category });
        }
        idx = source.indexOf(kw, idx + 1);
      }
    }
  }

  if (ranges.length === 0) {
    return [{ text: rawMessage, highlighted: false }];
  }

  ranges.sort((a, b) => a.start - b.start || b.end - a.end);

  const merged: Array<{ start: number; end: number; category: RuleCategory }> = [];
  for (const r of ranges) {
    const last = merged[merged.length - 1];
    if (!last || r.start >= last.end) {
      merged.push({ ...r });
    } else if (r.end > last.end) {
      last.end = r.end;
    }
  }

  const segments: HighlightSegment[] = [];
  let cursor = 0;
  for (const span of merged) {
    if (span.start > cursor) {
      segments.push({ text: rawMessage.slice(cursor, span.start), highlighted: false });
    }
    segments.push({
      text: rawMessage.slice(span.start, span.end),
      highlighted: true,
      category: span.category,
    });
    cursor = span.end;
  }
  if (cursor < rawMessage.length) {
    segments.push({ text: rawMessage.slice(cursor), highlighted: false });
  }
  return segments;
}
