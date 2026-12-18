#ifndef SCAMSHIELD_CORE_H
#define SCAMSHIELD_CORE_H

#define MAX_SMS_LEN 1024
#define MAX_SCORE   100
#define MAX_MATCHES 32

typedef enum {
    RISK_LOW = 0,
    RISK_MEDIUM = 1,
    RISK_HIGH = 2
} RiskTier;

typedef struct {
    const char *keyword;
    int weight;
    const char *category;
    const char *reason;
} ScamRule;

typedef struct {
    char category[32];
    char trigger[64];
    char reason[128];
    int weight;
} RuleMatch;

typedef struct {
    char lower_sms[MAX_SMS_LEN];
    char norm_sms[MAX_SMS_LEN];
    RuleMatch matches[MAX_MATCHES];
    int match_count;
    int score;
    RiskTier tier;
    const char *tier_label;
    const char *advice;
    int excl_count;
    int caps_words;
} AnalysisResult;

/* Analyze raw SMS text and populate fixed-size AnalysisResult (zero heap alloc). */
void scamshield_analyze(const char *raw_sms, AnalysisResult *out);

/* Expose the static rule catalog for UI display or inspection. */
int scamshield_rule_count(void);
const ScamRule *scamshield_get_rules(void);

#endif /* SCAMSHIELD_CORE_H */
