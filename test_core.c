#include "scamshield_core.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_empty_and_safe(void) {
    AnalysisResult res;

    scamshield_analyze("", &res);
    assert(res.score == 0);
    assert(res.tier == RISK_LOW);
    assert(res.match_count == 0);

    /* Ensure "shipping" does NOT falsely trigger the "pin" rule */
    scamshield_analyze("Your Amazon shipping update says it arrives tomorrow!", &res);
    assert(res.score == 0);
    assert(res.tier == RISK_LOW);
    assert(res.match_count == 0);
}

static void test_leetspeak_and_digits(void) {
    AnalysisResult res;

    scamshield_analyze("Your @ccount is $u$p3nd3d! Enter 0tp & p4$$w0rd at b1t.ly/verify", &res);
    assert(strstr(res.norm_sms, "suspended") != NULL);
    assert(strstr(res.norm_sms, "otp") != NULL);
    assert(strstr(res.norm_sms, "password") != NULL);
    assert(strstr(res.norm_sms, "bit.ly") != NULL);
    assert(res.score == 100);
    assert(res.tier == RISK_HIGH);

    /* Ensure "24 hours" still matches even though '4' decodes to 'a' in norm_sms */
    scamshield_analyze("Respond within 24 hours.", &res);
    assert(res.score == 15);
    assert(res.match_count == 1);
    assert(strcmp(res.matches[0].trigger, "24 hours") == 0);
}

static void test_formatting_heuristics_and_medium(void) {
    AnalysisResult res;

    /* Single acronym OTP should not trigger ALL-CAPS shouting bonus */
    scamshield_analyze("Your OTP is 482910.", &res);
    assert(res.caps_words == 1);
    assert(res.score == 25);
    assert(res.tier == RISK_MEDIUM);

    /* Multiple ALL-CAPS + >= 3 exclamation marks + act now + click here */
    scamshield_analyze("FLASH SALE! 50% OFF! Click here before offer expires — ACT NOW!!", &res);
    assert(res.excl_count == 4);
    assert(res.caps_words >= 3);
    assert(res.score == 50);
    assert(res.tier == RISK_MEDIUM);
}

static void test_rule_catalog_count(void) {
    assert(scamshield_rule_count() == 24);
    assert(scamshield_get_rules() != NULL);
}

int main(void) {
    test_empty_and_safe();
    test_leetspeak_and_digits();
    test_formatting_heuristics_and_medium();
    test_rule_catalog_count();
    printf("All ScamShield core unit tests passed.\n");
    return 0;
}
