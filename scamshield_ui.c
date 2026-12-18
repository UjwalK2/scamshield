/*
 * ScamShield Native Linux Desktop UI (GTK 3 + C11)
 * Zero webviews, 100% offline, native Linux desktop application.
 */
#include "scamshield_core.h"

#include <gdk/gdkkeysyms.h>
#include <gtk/gtk.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    GtkWidget *window;
    GtkWidget *text_view;
    GtkTextBuffer *text_buffer;
    GtkWidget *char_count_label;
    GtkWidget *live_toggle;

    GtkWidget *hero_card;
    GtkWidget *score_label;
    GtkWidget *tier_badge;
    GtkWidget *risk_bar;
    GtkWidget *advice_label;
    GtkWidget *norm_label;
    GtkWidget *matches_header;
    GtkWidget *rules_list;
} AppWidgets;

typedef struct {
    const char *button_label;
    const char *sms_text;
} DemoPreset;

static const DemoPreset PRESETS[] = {
    {
        "Scam #1: Bank KYC + 0TP",
        "URGENT: Dear customer your SBI KYC is pending & account will be BLOCKED in 24 hours! "
        "Click here http://bit.ly/sbi-kyc-updt and enter your 0TP & CVV immediately!!!"
    },
    {
        "Scam #2: Electricity Cut",
        "Final notice: Your electricity cut is scheduled tonight due to unpaid bill. "
        "Call +91-9876543210 or share code from SMS to avoid disconnection."
    },
    {
        "Borderline: Flash Sale",
        "FLASH SALE! 50% OFF today only! Click here to claim your reward before offer expires — ACT NOW!!"
    },
    {
        "Safe: Normal Message",
        "Hey, reaching home in 15 mins. Your Amazon shipping update says it arrives tomorrow!"
    }
};

static const char *APP_CSS =
    ".app-window { background-color: #0b1120; color: #e2e8f0; }"
    "headerbar { background-image: none; background-color: #0f172a; color: #f8fafc; "
    "            border-bottom: 1px solid #1e293b; padding: 4px 10px; }"
    "headerbar .title { font-weight: bold; font-size: 15px; color: #f8fafc; }"
    "headerbar .subtitle { font-size: 11px; color: #94a3b8; }"
    ".header-pill { background-color: #1e293b; color: #38bdf8; border: 1px solid #334155; "
    "               border-radius: 6px; padding: 4px 10px; font-size: 11px; font-weight: bold; }"
    ".card { background-color: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 14px; }"
    ".card-low    { border-color: #166534; }"
    ".card-medium { border-color: #92400e; }"
    ".card-high   { border-color: #991b1b; }"
    ".section-title { font-weight: bold; font-size: 13px; color: #f1f5f9; }"
    ".muted-text { font-size: 11px; color: #94a3b8; }"
    ".input-frame { border: 1px solid #334155; border-radius: 8px; background-color: #0f172a; }"
    ".sms-input { font-size: 13px; color: #f8fafc; background-color: #0f172a; caret-color: #38bdf8; }"
    ".sms-input text { background-color: #0f172a; color: #f8fafc; }"
    ".btn-primary { background-image: none; background-color: #0284c7; color: #ffffff; "
    "               border: 1px solid #0ea5e9; border-radius: 7px; padding: 7px 16px; font-weight: bold; }"
    ".btn-primary:hover { background-color: #0ea5e9; }"
    ".btn-secondary { background-image: none; background-color: #1e293b; color: #e2e8f0; "
    "                 border: 1px solid #334155; border-radius: 7px; padding: 7px 14px; }"
    ".btn-secondary:hover { background-color: #334155; }"
    ".btn-preset { background-image: none; background-color: #0f172a; color: #cbd5e1; "
    "              border: 1px solid #334155; border-radius: 7px; padding: 8px 10px; font-size: 12px; }"
    ".btn-preset:hover { background-color: #1e293b; border-color: #38bdf8; color: #f8fafc; }"
    ".score-value { font-size: 30px; font-weight: bold; color: #f8fafc; }"
    ".tier-badge { border-radius: 6px; padding: 4px 10px; font-weight: bold; font-size: 12px; }"
    ".tier-low    { background-color: #052e16; color: #4ade80; border: 1px solid #166534; }"
    ".tier-medium { background-color: #451a03; color: #fbbf24; border: 1px solid #92400e; }"
    ".tier-high   { background-color: #450a0a; color: #f87171; border: 1px solid #991b1b; }"
    "progressbar trough { min-height: 10px; border-radius: 5px; background-color: #1e293b; border: none; }"
    "progressbar progress { min-height: 10px; border-radius: 5px; border: none; }"
    ".bar-low progress    { background-color: #22c55e; }"
    ".bar-medium progress { background-color: #f59e0b; }"
    ".bar-high progress   { background-color: #ef4444; }"
    ".advice-box { background-color: #0f172a; border: 1px solid #1e293b; border-radius: 7px; "
    "              padding: 9px 12px; color: #cbd5e1; font-size: 12px; }"
    ".mono-box { background-color: #0f172a; border: 1px solid #1e293b; border-radius: 7px; "
    "            padding: 9px 12px; font-family: monospace; font-size: 12px; color: #7dd3fc; }"
    ".rules-list { background-color: transparent; }"
    ".rules-list row { background-color: #0f172a; border: 1px solid #1e293b; border-radius: 8px; "
    "                  margin-bottom: 6px; padding: 8px 12px; }"
    ".cat-tag { background-color: #1e293b; color: #38bdf8; border-radius: 5px; "
    "           padding: 2px 7px; font-size: 11px; font-weight: bold; }"
    ".pts-tag { color: #f87171; font-weight: bold; font-size: 12px; }"
    ".rule-kw { color: #f8fafc; font-weight: bold; font-family: monospace; font-size: 12px; }"
    ".rule-reason { color: #94a3b8; font-size: 12px; }"
    "checkbutton { color: #cbd5e1; font-size: 12px; }";

static void remove_tier_classes(GtkWidget *w) {
    GtkStyleContext *ctx = gtk_widget_get_style_context(w);
    gtk_style_context_remove_class(ctx, "card-low");
    gtk_style_context_remove_class(ctx, "card-medium");
    gtk_style_context_remove_class(ctx, "card-high");
    gtk_style_context_remove_class(ctx, "tier-low");
    gtk_style_context_remove_class(ctx, "tier-medium");
    gtk_style_context_remove_class(ctx, "tier-high");
    gtk_style_context_remove_class(ctx, "bar-low");
    gtk_style_context_remove_class(ctx, "bar-medium");
    gtk_style_context_remove_class(ctx, "bar-high");
}

static void clear_list_box(GtkWidget *list_box) {
    GList *children = gtk_container_get_children(GTK_CONTAINER(list_box));
    for (GList *it = children; it != NULL; it = it->next) {
        gtk_widget_destroy(GTK_WIDGET(it->data));
    }
    g_list_free(children);
}

static void add_rule_row(GtkWidget *list_box, const char *cat, const char *trig,
                         const char *reason, int weight) {
    GtkWidget *row_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    GtkWidget *top_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);

    GtkWidget *cat_lbl = gtk_label_new(cat);
    gtk_style_context_add_class(gtk_widget_get_style_context(cat_lbl), "cat-tag");

    GtkWidget *kw_lbl = gtk_label_new(trig);
    gtk_style_context_add_class(gtk_widget_get_style_context(kw_lbl), "rule-kw");

    char pts_buf[24];
    snprintf(pts_buf, sizeof(pts_buf), "+%d pts", weight);
    GtkWidget *pts_lbl = gtk_label_new(pts_buf);
    gtk_style_context_add_class(gtk_widget_get_style_context(pts_lbl), "pts-tag");

    gtk_box_pack_start(GTK_BOX(top_row), cat_lbl, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(top_row), kw_lbl,  FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(top_row),   pts_lbl, FALSE, FALSE, 0);

    GtkWidget *reason_lbl = gtk_label_new(reason);
    gtk_label_set_xalign(GTK_LABEL(reason_lbl), 0.0f);
    gtk_label_set_line_wrap(GTK_LABEL(reason_lbl), TRUE);
    gtk_style_context_add_class(gtk_widget_get_style_context(reason_lbl), "rule-reason");

    gtk_box_pack_start(GTK_BOX(row_box), top_row,    FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(row_box), reason_lbl, FALSE, FALSE, 0);

    gtk_container_add(GTK_CONTAINER(list_box), row_box);
}

static void run_analysis(AppWidgets *app) {
    GtkTextIter start, end;
    gtk_text_buffer_get_start_iter(app->text_buffer, &start);
    gtk_text_buffer_get_end_iter(app->text_buffer, &end);
    gchar *raw_text = gtk_text_buffer_get_text(app->text_buffer, &start, &end, FALSE);

    size_t len = strlen(raw_text);
    char count_buf[48];
    snprintf(count_buf, sizeof(count_buf), "%zu / %d chars",
             len > (MAX_SMS_LEN - 1) ? (size_t)(MAX_SMS_LEN - 1) : len, MAX_SMS_LEN - 1);
    gtk_label_set_text(GTK_LABEL(app->char_count_label), count_buf);

    AnalysisResult res;
    scamshield_analyze(raw_text, &res);
    g_free(raw_text);

    char score_buf[32];
    snprintf(score_buf, sizeof(score_buf), "%d / 100", res.score);
    gtk_label_set_text(GTK_LABEL(app->score_label), score_buf);

    char tier_buf[32];
    snprintf(tier_buf, sizeof(tier_buf), "%s RISK", res.tier_label);
    gtk_label_set_text(GTK_LABEL(app->tier_badge), tier_buf);

    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(app->risk_bar), (double)res.score / 100.0);
    gtk_label_set_text(GTK_LABEL(app->advice_label), res.advice);
    gtk_label_set_text(GTK_LABEL(app->norm_label),
                       res.norm_sms[0] ? res.norm_sms : "(waiting for SMS input...)");

    remove_tier_classes(app->hero_card);
    remove_tier_classes(app->tier_badge);
    remove_tier_classes(app->risk_bar);

    if (res.tier == RISK_HIGH) {
        gtk_style_context_add_class(gtk_widget_get_style_context(app->hero_card), "card-high");
        gtk_style_context_add_class(gtk_widget_get_style_context(app->tier_badge), "tier-high");
        gtk_style_context_add_class(gtk_widget_get_style_context(app->risk_bar), "bar-high");
    } else if (res.tier == RISK_MEDIUM) {
        gtk_style_context_add_class(gtk_widget_get_style_context(app->hero_card), "card-medium");
        gtk_style_context_add_class(gtk_widget_get_style_context(app->tier_badge), "tier-medium");
        gtk_style_context_add_class(gtk_widget_get_style_context(app->risk_bar), "bar-medium");
    } else {
        gtk_style_context_add_class(gtk_widget_get_style_context(app->hero_card), "card-low");
        gtk_style_context_add_class(gtk_widget_get_style_context(app->tier_badge), "tier-low");
        gtk_style_context_add_class(gtk_widget_get_style_context(app->risk_bar), "bar-low");
    }

    char header_buf[48];
    snprintf(header_buf, sizeof(header_buf), "Triggered Rules (%d)", res.match_count);
    gtk_label_set_text(GTK_LABEL(app->matches_header), header_buf);

    clear_list_box(app->rules_list);
    if (res.match_count == 0) {
        GtkWidget *empty_lbl = gtk_label_new("No scam triggers detected in this message.");
        gtk_label_set_xalign(GTK_LABEL(empty_lbl), 0.0f);
        gtk_style_context_add_class(gtk_widget_get_style_context(empty_lbl), "rule-reason");
        gtk_container_add(GTK_CONTAINER(app->rules_list), empty_lbl);
    } else {
        for (int i = 0; i < res.match_count; i++) {
            add_rule_row(app->rules_list,
                         res.matches[i].category,
                         res.matches[i].trigger,
                         res.matches[i].reason,
                         res.matches[i].weight);
        }
    }
    gtk_widget_show_all(app->rules_list);
}

static void on_analyze_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    run_analysis((AppWidgets *)user_data);
}

static void on_clear_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    AppWidgets *app = (AppWidgets *)user_data;
    gtk_text_buffer_set_text(app->text_buffer, "", -1);
    run_analysis(app);
}

static void on_buffer_changed(GtkTextBuffer *buf, gpointer user_data) {
    (void)buf;
    AppWidgets *app = (AppWidgets *)user_data;
    if (gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->live_toggle))) {
        run_analysis(app);
    } else {
        GtkTextIter start, end;
        gtk_text_buffer_get_start_iter(app->text_buffer, &start);
        gtk_text_buffer_get_end_iter(app->text_buffer, &end);
        gchar *raw = gtk_text_buffer_get_text(app->text_buffer, &start, &end, FALSE);
        char count_buf[48];
        snprintf(count_buf, sizeof(count_buf), "%zu / %d chars", strlen(raw), MAX_SMS_LEN - 1);
        gtk_label_set_text(GTK_LABEL(app->char_count_label), count_buf);
        g_free(raw);
    }
}

static gboolean on_text_key_press(GtkWidget *widget, GdkEventKey *event, gpointer user_data) {
    (void)widget;
    if ((event->state & GDK_CONTROL_MASK) &&
        (event->keyval == GDK_KEY_Return || event->keyval == GDK_KEY_KP_Enter)) {
        run_analysis((AppWidgets *)user_data);
        return TRUE;
    }
    return FALSE;
}

typedef struct {
    AppWidgets *app;
    int preset_index;
} PresetAction;

static PresetAction g_preset_actions[4];

static void on_preset_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    PresetAction *act = (PresetAction *)user_data;
    gtk_text_buffer_set_text(act->app->text_buffer, PRESETS[act->preset_index].sms_text, -1);
    run_analysis(act->app);
}

static void on_catalog_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    AppWidgets *app = (AppWidgets *)user_data;
    GtkWidget *dialog = gtk_dialog_new_with_buttons(
        "ScamShield Rule Catalog",
        GTK_WINDOW(app->window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        "_Close", GTK_RESPONSE_CLOSE,
        NULL);
    gtk_window_set_default_size(GTK_WINDOW(dialog), 560, 480);
    gtk_style_context_add_class(gtk_widget_get_style_context(dialog), "app-window");

    GtkWidget *content = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw),
                                   GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_margin_top(sw, 12);
    gtk_widget_set_margin_bottom(sw, 12);
    gtk_widget_set_margin_start(sw, 12);
    gtk_widget_set_margin_end(sw, 12);

    GtkWidget *lb = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(lb), GTK_SELECTION_NONE);
    gtk_style_context_add_class(gtk_widget_get_style_context(lb), "rules-list");

    const ScamRule *rules = scamshield_get_rules();
    int count = scamshield_rule_count();
    for (int i = 0; i < count; i++) {
        add_rule_row(lb, rules[i].category, rules[i].keyword, rules[i].reason, rules[i].weight);
    }

    gtk_container_add(GTK_CONTAINER(sw), lb);
    gtk_box_pack_start(GTK_BOX(content), sw, TRUE, TRUE, 0);
    gtk_widget_show_all(dialog);
    gtk_dialog_run(GTK_DIALOG(dialog));
    gtk_widget_destroy(dialog);
}

int main(int argc, char *argv[]) {
    static AppWidgets app;
    gtk_init(&argc, &argv);

    /* Apply custom dark GTK CSS theme */
    GtkCssProvider *provider = gtk_css_provider_new();
    gtk_css_provider_load_from_data(provider, APP_CSS, -1, NULL);
    gtk_style_context_add_provider_for_screen(
        gdk_screen_get_default(),
        GTK_STYLE_PROVIDER(provider),
        GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(provider);

    app.window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_default_size(GTK_WINDOW(app.window), 980, 660);
    gtk_window_set_position(GTK_WINDOW(app.window), GTK_WIN_POS_CENTER);
    gtk_style_context_add_class(gtk_widget_get_style_context(app.window), "app-window");
    g_signal_connect(app.window, "destroy", G_CALLBACK(gtk_main_quit), NULL);

    /* Native GTK HeaderBar */
    GtkWidget *header = gtk_header_bar_new();
    gtk_header_bar_set_show_close_button(GTK_HEADER_BAR(header), TRUE);
    gtk_header_bar_set_title(GTK_HEADER_BAR(header), "ScamShield");
    gtk_header_bar_set_subtitle(GTK_HEADER_BAR(header),
                                "Offline Linux SMS Phishing & OTP Scam Detector");

    GtkWidget *catalog_btn = gtk_button_new_with_label("Rule Catalog (24)");
    gtk_style_context_add_class(gtk_widget_get_style_context(catalog_btn), "btn-secondary");
    g_signal_connect(catalog_btn, "clicked", G_CALLBACK(on_catalog_clicked), &app);
    gtk_header_bar_pack_end(GTK_HEADER_BAR(header), catalog_btn);

    GtkWidget *offline_pill = gtk_label_new("100% OFFLINE C11");
    gtk_style_context_add_class(gtk_widget_get_style_context(offline_pill), "header-pill");
    gtk_header_bar_pack_end(GTK_HEADER_BAR(header), offline_pill);
    gtk_window_set_titlebar(GTK_WINDOW(app.window), header);

    /* Main two-column split */
    GtkWidget *root_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 16);
    gtk_widget_set_margin_top(root_box, 16);
    gtk_widget_set_margin_bottom(root_box, 16);
    gtk_widget_set_margin_start(root_box, 16);
    gtk_widget_set_margin_end(root_box, 16);
    gtk_container_add(GTK_CONTAINER(app.window), root_box);

    /* ---------------- LEFT PANE: INPUT & PRESETS ---------------- */
    GtkWidget *left_pane = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_size_request(left_pane, 420, -1);
    gtk_box_pack_start(GTK_BOX(root_box), left_pane, FALSE, TRUE, 0);

    GtkWidget *input_card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_style_context_add_class(gtk_widget_get_style_context(input_card), "card");
    gtk_box_pack_start(GTK_BOX(left_pane), input_card, TRUE, TRUE, 0);

    GtkWidget *input_hdr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *in_title = gtk_label_new("Incoming SMS Message");
    gtk_style_context_add_class(gtk_widget_get_style_context(in_title), "section-title");
    app.char_count_label = gtk_label_new("0 / 1023 chars");
    gtk_style_context_add_class(gtk_widget_get_style_context(app.char_count_label), "muted-text");
    gtk_box_pack_start(GTK_BOX(input_hdr), in_title, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(input_hdr), app.char_count_label, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(input_card), input_hdr, FALSE, FALSE, 0);

    GtkWidget *input_sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(input_sw),
                                   GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_style_context_add_class(gtk_widget_get_style_context(input_sw), "input-frame");
    app.text_view = gtk_text_view_new();
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(app.text_view), GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(app.text_view), 10);
    gtk_text_view_set_right_margin(GTK_TEXT_VIEW(app.text_view), 10);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(app.text_view), 10);
    gtk_text_view_set_bottom_margin(GTK_TEXT_VIEW(app.text_view), 10);
    gtk_style_context_add_class(gtk_widget_get_style_context(app.text_view), "sms-input");
    app.text_buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(app.text_view));
    g_signal_connect(app.text_buffer, "changed", G_CALLBACK(on_buffer_changed), &app);
    g_signal_connect(app.text_view, "key-press-event", G_CALLBACK(on_text_key_press), &app);
    gtk_container_add(GTK_CONTAINER(input_sw), app.text_view);
    gtk_box_pack_start(GTK_BOX(input_card), input_sw, TRUE, TRUE, 0);

    GtkWidget *btn_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *analyze_btn = gtk_button_new_with_label("Analyze Message");
    gtk_style_context_add_class(gtk_widget_get_style_context(analyze_btn), "btn-primary");
    g_signal_connect(analyze_btn, "clicked", G_CALLBACK(on_analyze_clicked), &app);

    GtkWidget *clear_btn = gtk_button_new_with_label("Clear");
    gtk_style_context_add_class(gtk_widget_get_style_context(clear_btn), "btn-secondary");
    g_signal_connect(clear_btn, "clicked", G_CALLBACK(on_clear_clicked), &app);

    app.live_toggle = gtk_check_button_new_with_label("Live scan");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app.live_toggle), TRUE);

    gtk_box_pack_start(GTK_BOX(btn_row), analyze_btn, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(btn_row), clear_btn, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(btn_row), app.live_toggle, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(input_card), btn_row, FALSE, FALSE, 0);

    /* Quick Demo Presets Card */
    GtkWidget *preset_card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_style_context_add_class(gtk_widget_get_style_context(preset_card), "card");
    gtk_box_pack_start(GTK_BOX(left_pane), preset_card, FALSE, FALSE, 0);

    GtkWidget *preset_hdr = gtk_label_new("Quick Demo Presets (Click to Load)");
    gtk_label_set_xalign(GTK_LABEL(preset_hdr), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(preset_hdr), "section-title");
    gtk_box_pack_start(GTK_BOX(preset_card), preset_hdr, FALSE, FALSE, 0);

    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 8);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 8);
    gtk_grid_set_column_homogeneous(GTK_GRID(grid), TRUE);
    for (int i = 0; i < 4; i++) {
        g_preset_actions[i].app = &app;
        g_preset_actions[i].preset_index = i;
        GtkWidget *pbtn = gtk_button_new_with_label(PRESETS[i].button_label);
        gtk_style_context_add_class(gtk_widget_get_style_context(pbtn), "btn-preset");
        g_signal_connect(pbtn, "clicked", G_CALLBACK(on_preset_clicked), &g_preset_actions[i]);
        gtk_grid_attach(GTK_GRID(grid), pbtn, i % 2, i / 2, 1, 1);
    }
    gtk_box_pack_start(GTK_BOX(preset_card), grid, FALSE, FALSE, 0);

    GtkWidget *hint_lbl = gtk_label_new("Tip: Press Ctrl+Enter anytime to run analysis.");
    gtk_label_set_xalign(GTK_LABEL(hint_lbl), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(hint_lbl), "muted-text");
    gtk_box_pack_start(GTK_BOX(left_pane), hint_lbl, FALSE, FALSE, 0);

    /* ---------------- RIGHT PANE: REPORT ---------------- */
    GtkWidget *right_pane = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_box_pack_start(GTK_BOX(root_box), right_pane, TRUE, TRUE, 0);

    /* Hero Risk Score Card */
    app.hero_card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_style_context_add_class(gtk_widget_get_style_context(app.hero_card), "card");
    gtk_box_pack_start(GTK_BOX(right_pane), app.hero_card, FALSE, FALSE, 0);

    GtkWidget *score_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    app.score_label = gtk_label_new("0 / 100");
    gtk_style_context_add_class(gtk_widget_get_style_context(app.score_label), "score-value");
    app.tier_badge = gtk_label_new("LOW RISK");
    gtk_style_context_add_class(gtk_widget_get_style_context(app.tier_badge), "tier-badge");
    gtk_widget_set_valign(app.tier_badge, GTK_ALIGN_CENTER);
    gtk_box_pack_start(GTK_BOX(score_row), app.score_label, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(score_row), app.tier_badge, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(app.hero_card), score_row, FALSE, FALSE, 0);

    app.risk_bar = gtk_progress_bar_new();
    gtk_box_pack_start(GTK_BOX(app.hero_card), app.risk_bar, FALSE, FALSE, 0);

    app.advice_label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(app.advice_label), 0.0f);
    gtk_label_set_line_wrap(GTK_LABEL(app.advice_label), TRUE);
    gtk_style_context_add_class(gtk_widget_get_style_context(app.advice_label), "advice-box");
    gtk_box_pack_start(GTK_BOX(app.hero_card), app.advice_label, FALSE, FALSE, 0);

    /* Leetspeak Normalized Preview Card */
    GtkWidget *norm_card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_style_context_add_class(gtk_widget_get_style_context(norm_card), "card");
    gtk_box_pack_start(GTK_BOX(right_pane), norm_card, FALSE, FALSE, 0);

    GtkWidget *norm_hdr = gtk_label_new("Normalized Text (Leetspeak Decoded)");
    gtk_label_set_xalign(GTK_LABEL(norm_hdr), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(norm_hdr), "section-title");
    gtk_box_pack_start(GTK_BOX(norm_card), norm_hdr, FALSE, FALSE, 0);

    app.norm_label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(app.norm_label), 0.0f);
    gtk_label_set_line_wrap(GTK_LABEL(app.norm_label), TRUE);
    gtk_label_set_line_wrap_mode(GTK_LABEL(app.norm_label), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_selectable(GTK_LABEL(app.norm_label), TRUE);
    gtk_style_context_add_class(gtk_widget_get_style_context(app.norm_label), "mono-box");
    gtk_box_pack_start(GTK_BOX(norm_card), app.norm_label, FALSE, FALSE, 0);

    /* Triggered Rules Breakdown Card */
    GtkWidget *rules_card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_style_context_add_class(gtk_widget_get_style_context(rules_card), "card");
    gtk_box_pack_start(GTK_BOX(right_pane), rules_card, TRUE, TRUE, 0);

    app.matches_header = gtk_label_new("Triggered Rules (0)");
    gtk_label_set_xalign(GTK_LABEL(app.matches_header), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(app.matches_header), "section-title");
    gtk_box_pack_start(GTK_BOX(rules_card), app.matches_header, FALSE, FALSE, 0);

    GtkWidget *rules_sw = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(rules_sw),
                                   GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    app.rules_list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(app.rules_list), GTK_SELECTION_NONE);
    gtk_style_context_add_class(gtk_widget_get_style_context(app.rules_list), "rules-list");
    gtk_container_add(GTK_CONTAINER(rules_sw), app.rules_list);
    gtk_box_pack_start(GTK_BOX(rules_card), rules_sw, TRUE, TRUE, 0);

    /* Preload Scam #1 so judges immediately see a rich analysis on launch */
    gtk_text_buffer_set_text(app.text_buffer, PRESETS[0].sms_text, -1);
    run_analysis(&app);

    gtk_widget_show_all(app.window);
    gtk_main();
    return 0;
}
