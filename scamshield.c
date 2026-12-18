/*
 * ScamShield - Offline SMS Phishing & OTP Scam Detector
 * Zero-dependency single-file C11 implementation for hackathon demo.
 */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_SMS_LEN 1024
#define MAX_SCORE   100

/* ANSI terminal color codes for the risk report */
#define CLR_RESET  "\033[0m"
#define CLR_BOLD   "\033[1m"
#define CLR_DIM    "\033[2m"
#define CLR_RED    "\033[1;31m"
#define CLR_YELLOW "\033[1;33m"
#define CLR_GREEN  "\033[1;32m"
#define CLR_CYAN   "\033[36m"

typedef struct {
    const char *keyword;
    int weight;
    const char *category;
    const char *reason;
} ScamRule;

/* Weighted rule table covering common Indian and global SMS scam patterns */
static const ScamRule RULES[] = {
    /* OTP / Credential Theft */
    {"otp",             25, "OTP/Credential",  "Requests or targets a one-time password"},
    {"pin",             20, "OTP/Credential",  "Asks for sensitive banking or ATM PIN"},
    {"cvv",             30, "OTP/Credential",  "Asks for card security code (CVV)"},
    {"password",        25, "OTP/Credential",  "Attempts to harvest account password"},
    {"share code",      25, "OTP/Credential",  "Pushes victim to share verification code"},
    /* KYC / Account Threats */
    {"kyc",             20, "KYC/Threat",      "Common KYC verification phishing lure"},
    {"suspended",       25, "KYC/Threat",      "Threatens sudden account suspension"},
    {"blocked",         25, "KYC/Threat",      "Claims bank card or account is blocked"},
    {"deactivated",     25, "KYC/Threat",      "Threatens imminent service deactivation"},
    {"electricity cut", 30, "KYC/Threat",      "Classic utility disconnection scam threat"},
    /* Urgency Manipulation */
    {"urgent",          15, "Urgency",         "Uses high-pressure urgency language"},
    {"immediately",     15, "Urgency",         "Pressures instant action without verifying"},
    {"24 hours",        15, "Urgency",         "Sets artificial 24-hour deadline"},
    {"final notice",    20, "Urgency",         "Simulates final legal/billing warning"},
    {"act now",         15, "Urgency",         "Marketing or scam call-to-action pressure"},
    /* Suspicious Links & Payments */
    {"bit.ly",          25, "Link/Payment",    "Obfuscated short URL hides real destination"},
    {"tinyurl",         25, "Link/Payment",    "Shortened URL often used in phishing"},
    {"http://",         20, "Link/Payment",    "Insecure unencrypted HTTP link"},
    {"click here",      15, "Link/Payment",    "Generic bait urging user to tap a link"},
    {"refund",          15, "Link/Payment",    "Fake tax or order refund lure"},
    {"lottery",         25, "Link/Payment",    "Unsolicited lottery prize scam"},
    {"prize",           20, "Link/Payment",    "Fake giveaway or reward claim"},
    {"parcel",          15, "Link/Payment",    "Fake delivery/customs fee phishing lure"},
    {"unpaid",          20, "Link/Payment",    "Claims unpaid bill or toll fee"}
};

/* Map common leetspeak/lookalike characters to plain lowercase ASCII */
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

/* Produce both plain lowercase and leetspeak-decoded copies of the SMS */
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

/* Check for excessive '!' characters and multiple ALL-CAPS words */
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

static void analyze_sms(const char *raw_sms) {
    char lower_sms[MAX_SMS_LEN];
    char norm_sms[MAX_SMS_LEN];
    int rule_count = (int)(sizeof(RULES) / sizeof(RULES[0]));
    int score = 0, hits = 0, excl_count = 0, caps_words = 0;

    normalize_sms(raw_sms, lower_sms, norm_sms);
    check_formatting(raw_sms, &excl_count, &caps_words);

    printf("\n" CLR_DIM "Normalized: %s" CLR_RESET "\n", norm_sms);
    printf(CLR_BOLD "Triggered Rules:" CLR_RESET "\n");

    for (int i = 0; i < rule_count; i++) {
        if (matches_keyword(norm_sms, RULES[i].keyword) ||
            matches_keyword(lower_sms, RULES[i].keyword)) {
            score += RULES[i].weight;
            hits++;
            printf("  [%s] +%d pts (%s) - %s\n",
                   RULES[i].category, RULES[i].weight, RULES[i].keyword, RULES[i].reason);
        }
    }

    if (excl_count >= 3) {
        score += 10;
        hits++;
        printf("  [Formatting] +10 pts (%d '!') - Excessive exclamation marks used for pressure\n",
               excl_count);
    }
    if (caps_words >= 2) {
        score += 10;
        hits++;
        printf("  [Formatting] +10 pts (%d ALL-CAPS) - Shouting/all-caps urgency pattern\n",
               caps_words);
    }
    if (hits == 0) {
        printf("  " CLR_DIM "None detected." CLR_RESET "\n");
    }
    if (score > MAX_SCORE) score = MAX_SCORE;

    /* Determine risk tier, color, and plain-English recommendation */
    const char *tier_clr = CLR_GREEN;
    const char *tier_lbl = "LOW";
    const char *advice   = "Looks safe, though always verify unexpected requests via official apps.";
    if (score >= 55) {
        tier_clr = CLR_RED;
        tier_lbl = "HIGH";
        advice   = "Likely scam! Never share OTPs/PINs or tap unknown links. Block & report.";
    } else if (score >= 25) {
        tier_clr = CLR_YELLOW;
        tier_lbl = "MEDIUM";
        advice   = "Proceed with caution. Verify sender independently before clicking or paying.";
    }

    printf("\n" CLR_BOLD "Risk Score: " CLR_RESET "%s%d / 100  [%s RISK]" CLR_RESET "\n",
           tier_clr, score, tier_lbl);
    printf(CLR_CYAN "Advice:     %s" CLR_RESET "\n", advice);
    printf("------------------------------------------------------------\n");
}

int main(void) {
    char buffer[MAX_SMS_LEN];

    printf(CLR_BOLD "=== ScamShield: Offline SMS Phishing Detector ===" CLR_RESET "\n");
    printf("Paste an SMS message below (type 'quit' or press Ctrl+D to exit):\n");

    while (1) {
        printf("\n" CLR_BOLD "SMS > " CLR_RESET);
        fflush(stdout);
        if (fgets(buffer, sizeof(buffer), stdin) == NULL) {
            printf("\nExiting ScamShield.\n");
            break;
        }
        /* Strip trailing newline / carriage return */
        buffer[strcspn(buffer, "\r\n")] = '\0';

        if (buffer[0] == '\0') continue;

        /* Case-insensitive check for "quit" */
        char cmd[8] = {0};
        for (int i = 0; i < 5 && buffer[i] != '\0'; i++) {
            cmd[i] = (char)tolower((unsigned char)buffer[i]);
        }
        if (strcmp(cmd, "quit") == 0) {
            printf("Stay safe! Exiting ScamShield.\n");
            break;
        }

        analyze_sms(buffer);
    }
    return 0;
}
