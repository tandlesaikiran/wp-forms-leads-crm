<?php
/**
 * Plugin Name: WP Forms & Leads CRM — Zero-Lost-Lead Form, SMTP & AI Webhook
 * Plugin URI:  https://github.com/tandlesaikiran/wp-forms-leads-crm
 * Description: Solves missed WordPress leads and broken wp_mail() delivery by storing every inquiry in a custom DB table with status CRM, CSV export, built-in SMTP mailer, n8n/Zapier/AI webhook dispatch, honeypot spam protection, and floating WhatsApp button.
 * Version:     1.0.0
 * Author:      Tandle Saikiran
 * Author URI:  https://webzap.in/
 * License:     MIT
 * Requires at least: 6.2
 * Requires PHP: 8.0
 */

if (!defined('ABSPATH')) {
    exit;
}

final class WP_Forms_Leads_CRM {
    private const OPT = 'wfl_settings';

    public function __construct() {
        register_activation_hook(__FILE__, [$this, 'install']);
        add_shortcode('wfl_lead_form', [$this, 'shortcode']);
        add_action('init', [$this, 'handle_submit']);
        add_action('phpmailer_init', [$this, 'configure_smtp']);
        add_action('wp_footer', [$this, 'render_whatsapp']);
        if (is_admin()) {
            add_action('admin_menu', [$this, 'menu']);
            add_action('admin_post_wfl_export_csv', [$this, 'export_csv']);
        }
    }

    private function table(): string {
        global $wpdb;
        return $wpdb->prefix . 'wfl_leads';
    }

    public function install(): void {
        global $wpdb;
        $table   = $this->table();
        $charset = $wpdb->get_charset_collate();
        $sql     = "CREATE TABLE {$table} (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            name VARCHAR(160) NOT NULL,
            email VARCHAR(190) NOT NULL,
            phone VARCHAR(60) DEFAULT '',
            message TEXT NOT NULL,
            source_url VARCHAR(255) DEFAULT '',
            status VARCHAR(30) DEFAULT 'New',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id)
        ) {$charset};";
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        dbDelta($sql);
    }

    private function opts(): array {
        return wp_parse_args((array) get_option(self::OPT, []), [
            'notify_email' => get_option('admin_email'),
            'webhook_url'  => '',
            'wa_number'    => '',
            'wa_text'      => 'Hi, I would like to discuss a project.',
            'smtp_enabled' => 0,
            'smtp_host'    => '',
            'smtp_port'    => 587,
            'smtp_user'    => '',
            'smtp_pass'    => '',
            'smtp_secure'  => 'tls',
            'smtp_from'    => get_option('admin_email'),
        ]);
    }

    public function configure_smtp($phpmailer): void {
        $o = $this->opts();
        if (empty($o['smtp_enabled']) || $o['smtp_host'] === '') {
            return;
        }
        $phpmailer->isSMTP();
        $phpmailer->Host       = $o['smtp_host'];
        $phpmailer->Port       = (int) $o['smtp_port'];
        $phpmailer->SMTPAuth   = $o['smtp_user'] !== '';
        $phpmailer->Username   = $o['smtp_user'];
        $phpmailer->Password   = $o['smtp_pass'];
        $phpmailer->SMTPSecure = $o['smtp_secure'];
        $phpmailer->From       = $o['smtp_from'];
    }

    public function shortcode(): string {
        $sent = isset($_GET['wfl_sent']) && $_GET['wfl_sent'] === '1';
        ob_start();
        if ($sent) {
            echo '<div style="padding:12px 16px;background:#ecfdf5;border:1px solid #6ee7b7;color:#065f46;border-radius:6px;margin-bottom:14px;">Thank you! Your inquiry has been received.</div>';
        }
        ?>
        <form method="post" style="display:grid;gap:10px;max-width:520px;">
            <?php wp_nonce_field('wfl_submit_nonce', 'wfl_nonce'); ?>
            <input type="text" name="wfl_website_hp" value="" style="display:none;" tabindex="-1" autocomplete="off" />
            <input type="text" name="wfl_name" placeholder="Full Name *" required style="padding:10px;border:1px solid #cbd5e1;border-radius:5px;" />
            <input type="email" name="wfl_email" placeholder="Email Address *" required style="padding:10px;border:1px solid #cbd5e1;border-radius:5px;" />
            <input type="tel" name="wfl_phone" placeholder="Phone / WhatsApp" style="padding:10px;border:1px solid #cbd5e1;border-radius:5px;" />
            <textarea name="wfl_message" rows="4" placeholder="How can we help you? *" required style="padding:10px;border:1px solid #cbd5e1;border-radius:5px;"></textarea>
            <button type="submit" name="wfl_submit" value="1" style="padding:11px 18px;background:#0f4c81;color:#fff;border:none;border-radius:5px;font-weight:600;cursor:pointer;">Send Inquiry</button>
        </form>
        <?php
        return (string) ob_get_clean();
    }

    public function handle_submit(): void {
        if (!isset($_POST['wfl_submit']) || !isset($_POST['wfl_nonce']) || !wp_verify_nonce(wp_unslash($_POST['wfl_nonce']), 'wfl_submit_nonce')) {
            return;
        }
        if (!empty($_POST['wfl_website_hp'])) {
            return; // honeypot triggered
        }
        global $wpdb;
        $name    = sanitize_text_field(wp_unslash($_POST['wfl_name'] ?? ''));
        $email   = sanitize_email(wp_unslash($_POST['wfl_email'] ?? ''));
        $phone   = sanitize_text_field(wp_unslash($_POST['wfl_phone'] ?? ''));
        $message = sanitize_textarea_field(wp_unslash($_POST['wfl_message'] ?? ''));
        $source  = esc_url_raw(wp_get_referer() ?: home_url('/'));

        if ($name === '' || !is_email($email) || $message === '') {
            return;
        }

        $wpdb->insert($this->table(), [
            'name'       => $name,
            'email'      => $email,
            'phone'      => $phone,
            'message'    => $message,
            'source_url' => $source,
            'status'     => 'New',
        ]);

        $o = $this->opts();
        if (is_email($o['notify_email'])) {
            wp_mail($o['notify_email'], 'New Lead: ' . $name, "Name: {$name}\nEmail: {$email}\nPhone: {$phone}\nSource: {$source}\n\n{$message}");
        }
        if ($o['webhook_url'] !== '' && filter_var($o['webhook_url'], FILTER_VALIDATE_URL)) {
            wp_remote_post($o['webhook_url'], [
                'timeout' => 5,
                'headers' => ['Content-Type' => 'application/json'],
                'body'    => wp_json_encode(compact('name', 'email', 'phone', 'message', 'source')),
            ]);
        }

        wp_safe_redirect(add_query_arg('wfl_sent', '1', $source));
        exit;
    }

    public function render_whatsapp(): void {
        $o = $this->opts();
        $num = preg_replace('/[^0-9]/', '', (string) $o['wa_number']);
        if ($num !== '') {
            $url = 'https://wa.me/' . $num . '?text=' . rawurlencode((string) $o['wa_text']);
            echo '<a href="' . esc_url($url) . '" target="_blank" rel="noopener" style="position:fixed;bottom:18px;left:18px;z-index:9990;background:#16a34a;color:#fff;padding:11px 16px;border-radius:999px;font-weight:600;text-decoration:none;box-shadow:0 6px 18px rgba(0,0,0,.2);">WhatsApp Chat</a>' . "\n";
        }
    }

    public function menu(): void {
        add_menu_page('WP Forms & Leads CRM', 'Leads CRM', 'manage_options', 'wfl-leads', [$this, 'render_admin'], 'dashicons-email-alt', 59);
    }

    public function export_csv(): void {
        if (!current_user_can('manage_options') || !check_admin_referer('wfl_csv_nonce')) {
            wp_die('Unauthorized');
        }
        global $wpdb;
        $rows = $wpdb->get_results("SELECT id,name,email,phone,message,source_url,status,created_at FROM {$this->table()} ORDER BY id DESC", ARRAY_A);
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="wp-leads-' . gmdate('Ymd') . '.csv"');
        $out = fopen('php://output', 'w');
        fputcsv($out, ['ID', 'Name', 'Email', 'Phone', 'Message', 'Source', 'Status', 'Created']);
        foreach ((array) $rows as $r) {
            fputcsv($out, $r);
        }
        fclose($out);
        exit;
    }

    public function render_admin(): void {
        if (!current_user_can('manage_options')) {
            return;
        }
        global $wpdb;
        if (isset($_POST['wfl_save']) && check_admin_referer('wfl_cfg_nonce')) {
            update_option(self::OPT, [
                'notify_email' => sanitize_email(wp_unslash($_POST['notify_email'] ?? '')),
                'webhook_url'  => esc_url_raw(wp_unslash($_POST['webhook_url'] ?? '')),
                'wa_number'    => sanitize_text_field(wp_unslash($_POST['wa_number'] ?? '')),
                'wa_text'      => sanitize_text_field(wp_unslash($_POST['wa_text'] ?? '')),
                'smtp_enabled' => isset($_POST['smtp_enabled']) ? 1 : 0,
                'smtp_host'    => sanitize_text_field(wp_unslash($_POST['smtp_host'] ?? '')),
                'smtp_port'    => (int) ($_POST['smtp_port'] ?? 587),
                'smtp_user'    => sanitize_text_field(wp_unslash($_POST['smtp_user'] ?? '')),
                'smtp_pass'    => (string) wp_unslash($_POST['smtp_pass'] ?? ''),
                'smtp_secure'  => sanitize_key($_POST['smtp_secure'] ?? 'tls'),
                'smtp_from'    => sanitize_email(wp_unslash($_POST['smtp_from'] ?? '')),
            ]);
            echo '<div class="notice notice-success"><p>CRM &amp; SMTP settings saved.</p></div>';
        }
        if (isset($_POST['wfl_status_id'], $_POST['wfl_status_val']) && check_admin_referer('wfl_status_nonce')) {
            $wpdb->update($this->table(), ['status' => sanitize_text_field(wp_unslash($_POST['wfl_status_val']))], ['id' => (int) $_POST['wfl_status_id']]);
        }
        $o = $this->opts();
        $leads = $wpdb->get_results("SELECT * FROM {$this->table()} ORDER BY id DESC LIMIT 100", ARRAY_A);
        ?>
        <div class="wrap">
            <h1>WP Forms &amp; Leads CRM <small style="font-size:13px;color:#64748b;">Shortcode: <code>[wfl_lead_form]</code></small></h1>
            <p><a class="button" href="<?php echo esc_url(wp_nonce_url(admin_url('admin-post.php?action=wfl_export_csv'), 'wfl_csv_nonce')); ?>">Export Leads CSV</a></p>

            <table class="widefat striped" style="margin-bottom:24px;">
                <thead><tr><th>Date</th><th>Name</th><th>Contact</th><th>Message</th><th>Status</th></tr></thead>
                <tbody>
                <?php foreach ((array) $leads as $l): ?>
                    <tr>
                        <td><?php echo esc_html($l['created_at']); ?></td>
                        <td><strong><?php echo esc_html($l['name']); ?></strong></td>
                        <td><?php echo esc_html($l['email']); ?><br /><?php echo esc_html($l['phone']); ?></td>
                        <td><?php echo esc_html($l['message']); ?></td>
                        <td>
                            <form method="post">
                                <?php wp_nonce_field('wfl_status_nonce'); ?>
                                <input type="hidden" name="wfl_status_id" value="<?php echo esc_attr($l['id']); ?>" />
                                <select name="wfl_status_val" onchange="this.form.submit()">
                                    <?php foreach (['New', 'Contacted', 'Qualified', 'Won'] as $st): ?>
                                        <option <?php selected($l['status'], $st); ?>><?php echo esc_html($st); ?></option>
                                    <?php endforeach; ?>
                                </select>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>

            <h2>SMTP, AI/n8n Webhook &amp; WhatsApp Settings</h2>
            <form method="post">
                <?php wp_nonce_field('wfl_cfg_nonce'); ?>
                <table class="form-table">
                    <tr><th>Notification Email</th><td><input type="email" name="notify_email" value="<?php echo esc_attr($o['notify_email']); ?>" class="regular-text" /></td></tr>
                    <tr><th>AI / n8n / Zapier Webhook URL</th><td><input type="url" name="webhook_url" value="<?php echo esc_attr($o['webhook_url']); ?>" class="regular-text" /></td></tr>
                    <tr><th>WhatsApp Number (with country code)</th><td><input type="text" name="wa_number" value="<?php echo esc_attr($o['wa_number']); ?>" placeholder="919603781602" /></td></tr>
                    <tr><th>WhatsApp Prefill Message</th><td><input type="text" name="wa_text" value="<?php echo esc_attr($o['wa_text']); ?>" class="regular-text" /></td></tr>
                    <tr><th>Enable Custom SMTP</th><td><label><input type="checkbox" name="smtp_enabled" value="1" <?php checked(1, $o['smtp_enabled']); ?> /> Route <code>wp_mail()</code> through SMTP</label></td></tr>
                    <tr><th>SMTP Host / Port</th><td><input type="text" name="smtp_host" value="<?php echo esc_attr($o['smtp_host']); ?>" placeholder="smtp.gmail.com" /> <input type="number" name="smtp_port" value="<?php echo esc_attr($o['smtp_port']); ?>" style="width:80px;" /></td></tr>
                    <tr><th>SMTP User / Pass</th><td><input type="text" name="smtp_user" value="<?php echo esc_attr($o['smtp_user']); ?>" /> <input type="password" name="smtp_pass" value="<?php echo esc_attr($o['smtp_pass']); ?>" /></td></tr>
                    <tr><th>SMTP From / Secure</th><td><input type="email" name="smtp_from" value="<?php echo esc_attr($o['smtp_from']); ?>" /> <select name="smtp_secure"><option value="tls" <?php selected($o['smtp_secure'], 'tls'); ?>>TLS</option><option value="ssl" <?php selected($o['smtp_secure'], 'ssl'); ?>>SSL</option></select></td></tr>
                </table>
                <p><button class="button button-primary" name="wfl_save" value="1">Save CRM &amp; SMTP Settings</button></p>
            </form>
        </div>
        <?php
    }
}

new WP_Forms_Leads_CRM();
