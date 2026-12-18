#include "scamshield_core.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* Weighted rule table covering common Indian and global SMS scam patterns */
static const ScamRule RULES[] = {
    /* OTP / Credential Theft */
    {"otp",             25, "OTP/Credential", "Requests or targets a one-time password"},
    {"pin",             20, "OTP/Credential", "Asks for sensitive banking or ATM PIN"},
    {"cvv",             30, "OTP/Credential", "Asks for card security code (CVV)"},
    {"password",        25, "OTP/Credential", "Attempts to harvest account password"},
    {"share code",      25, "OTP/Credential", "Pushes victim to share verification code"},
    /* KYC / Account Threats */
    {"kyc",             20, "KYC/Threat",     "Common KYC verification phishing lure"},
    {"suspended",       25, "KYC/Threat",     "Threatens sudden account suspension"},
    {"blocked",         25, "KYC/Threat",     "Claims bank card or account is blocked"},
    {"deactivated",     25, "KYC/Threat",     "Threatens imminent service deactivation"},
    {"electricity cut", 30, "KYC/Threat",     "Classic utility disconnection scam threat"},
    /* Urgency Manipulation */
    {"urgent",          15, "Urgency",        "Uses high-pressure urgency language"},
    {"immediately",     15, "Urgency",        "Pressures instant action without verifying"},
    {"24 hours",        15, "Urgency",        "Sets artificial 24-hour deadline"},
    {"final notice",    20, "Urgency",        "Simulates final legal/billing warning"},
    {"act now",         15, "Urgency",        "Marketing or scam call-to-action pressure"},
    /* Suspicious Links & Payments */
    {"bit.ly",          25, "Link/Payment",   "Obfuscated short URL hides real destination"},
    {"tinyurl",         25, "Link/Payment",   "Shortened URL often used in phishing"},
    {"http://",         20, "Link/Payment",   "Insecure unencrypted HTTP link"},
    {"click here",      15, "Link/Payment",   "Generic bait urging user to tap a link"},
    {"refund",          15, "Link/Payment",   "Fake tax or order refund lure"},
    {"lottery",         25, "Link/Payment",   "Unsolicited lottery prize scam"},
    {"prize",           20, "Link/Payment",   "Fake giveaway or reward claim"},
    {"parcel",          15, "Link/Payment",   "Fake delivery/customs fee phishing lure"},
    {"unpaid",          20, "Link/Payment",   "Claims unpaid bill or toll fee"}
};

static char decode_leet(char ch) {
    switch (ch) {
        case '0': return 'o';
        case '1': return 'i';
        case '3': return 'e';
        case '4': return 'a';
        case '5': return 's';
        case '@': return 'a';
        case '$': return 's';
        default:  return (char)tolower((unsigned char)ch);
    }
}

static void normalize_sms(const char *src, char *lower_out, char *leet_out) {
    size_t i = 0;
    for (; src[i] != '\0' && i < MAX_SMS_LEN - 1; i++) {
        lower_out[i] = (char)tolower((unsigned char)src[i]);
        leet_out[i]  = decode_leet(src[i]);
    }
    lower_out[i] = '\0';
    leet_out[i]  = '\0';
}

/* Word-boundary-aware keyword search (prevents "pin" matching "shipping") */
static int matches_keyword(const char *text, const char *kw) {
    size_t kw_len = strlen(kw);
    int check_bounds = isalpha((unsigned char)kw[0]) && isalpha((unsigned char)kw[kw_len - 1]);
    const char *p = text;

    while ((p = strstr(p, kw)) != NULL) {
        if (!check_bounds) return 1;
        int left_ok  = (p == text) || !isalpha((unsigned char)p[-1]);
        int right_ok = !isalpha((unsigned char)p[kw_len]);
        if (left_ok && right_ok) return 1;
        p += 1;
    }
    return 0;
}

static void check_formatting(const char *raw, int *excl_count, int *caps_words) {
    int in_word = 0, upper_len = 0, has_lower = 0;
    *excl_count = 0;
    *caps_words = 0;

    for (size_t i = 0; raw[i] != '\0'; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (c == '!') (*excl_count)++;

        if (isalpha(c)) {
            in_word = 1;
            if (isupper(c)) upper_len++;
            else has_lower = 1;
        } else if (in_word) {
            if (!has_lower && upper_len >= 3) (*caps_words)++;
            in_word = 0;
            upper_len = 0;
            has_lower = 0;
        }
    }
    if (in_word && !has_lower && upper_len >= 3) (*caps_words)++;
}

static void add_match(AnalysisResult *out, const char *cat, const char *trig,
                      const char *reason, int weight) {
    if (out->match_count >= MAX_MATCHES) return;
    RuleMatch *m = &out->matches[out->match_count++];
    snprintf(m->category, sizeof(m->category), "%s", cat);
    snprintf(m->trigger,  sizeof(m->trigger),  "%s", trig);
    snprintf(m->reason,   sizeof(m->reason),   "%s", reason);
    m->weight = weight;
}

void scamshield_analyze(const char *raw_sms, AnalysisResult *out) {
    int rule_count = scamshield_rule_count();
    memset(out, 0, sizeof(*out));

    if (!raw_sms || raw_sms[0] == '\0') {
        out->tier = RISK_LOW;
        out->tier_label = "LOW";
        out->advice = "Paste or type an SMS message to inspect it offline.";
        return;
    }

    normalize_sms(raw_sms, out->lower_sms, out->norm_sms);
    check_formatting(raw_sms, &out->excl_count, &out->caps_words);

    for (int i = 0; i < rule_count; i++) {
        if (matches_keyword(out->norm_sms, RULES[i].keyword) ||
            matches_keyword(out->lower_sms, RULES[i].keyword)) {
            out->score += RULES[i].weight;
            add_match(out, RULES[i].category, RULES[i].keyword,
                      RULES[i].reason, RULES[i].weight);
        }
    }

    if (out->excl_count >= 3) {
        char trig[32];
        snprintf(trig, sizeof(trig), "%d '!' marks", out->excl_count);
        out->score += 10;
        add_match(out, "Formatting", trig,
                  "Excessive exclamation marks used for pressure", 10);
    }

    if (out->caps_words >= 2) {
        char trig[32];
        snprintf(trig, sizeof(trig), "%d ALL-CAPS", out->caps_words);
        out->score += 10;
        add_match(out, "Formatting", trig,
                  "Shouting/all-caps urgency pattern", 10);
    }

    if (out->score > MAX_SCORE) out->score = MAX_SCORE;

    if (out->score >= 55) {
        out->tier = RISK_HIGH;
        out->tier_label = "HIGH";
        out->advice = "Likely scam! Never share OTPs/PINs or tap unknown links. Block & report.";
    } else if (out->score >= 25) {
        out->tier = RISK_MEDIUM;
        out->tier_label = "MEDIUM";
        out->advice = "Proceed with caution. Verify sender independently before clicking or paying.";
    } else {
        out->tier = RISK_LOW;
        out->tier_label = "LOW";
        out->advice = "Looks safe, though always verify unexpected requests via official apps.";
    }
}

int scamshield_rule_count(void) {
    return (int)(sizeof(RULES) / sizeof(RULES[0]));
}

const ScamRule *scamshield_get_rules(void) {
    return RULES;
}
