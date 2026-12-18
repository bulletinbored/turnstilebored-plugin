<?php
/**
 * Plugin Name: turnstilebored
 * Version: 1.0.0
 * Author: bulletinbored contributors
 * Description: Cloudflare Turnstile protection for login and registration forms.
 * License: 0BSD
 */

declare(strict_types=1);

function turnstilebored_e(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function turnstilebored_t(string $key, string $fallback): string
{
    if (function_exists('pt')) {
        $value = pt('turnstilebored', $key);
        if ($value !== $key) {
            return (string)$value;
        }
    }
    return $fallback;
}

function turnstilebored_settings(): array
{
    global $pluginManager;
    $defaults = [
        'active' => true,
        'protect_login' => true,
        'protect_register' => true,
        'site_key' => '',
        'secret_key' => '',
    ];
    foreach ($defaults as $key => $default) {
        $defaults[$key] = $pluginManager->getSetting('turnstilebored', $key, $default);
    }
    return $defaults;
}

function turnstilebored_configured(): bool
{
    $s = turnstilebored_settings();
    return !empty($s['active'])
        && trim((string)$s['site_key']) !== ''
        && trim((string)$s['secret_key']) !== '';
}

function turnstilebored_protects(string $form): bool
{
    if (!turnstilebored_configured()) {
        return false;
    }
    $s = turnstilebored_settings();
    if ($form === 'login') {
        return !empty($s['protect_login']);
    }
    if ($form === 'register') {
        return !empty($s['protect_register']);
    }
    return false;
}

function turnstilebored_request_path(): string
{
    $path = (string)parse_url((string)($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
    $base = function_exists('base_url') ? trim((string)parse_url((string)base_url(), PHP_URL_PATH), '/') : '';
    $path = '/' . ltrim($path, '/');
    if ($base !== '') {
        $prefix = '/' . $base;
        if ($path === $prefix) {
            $path = '/';
        } elseif (str_starts_with($path, $prefix . '/')) {
            $path = substr($path, strlen($prefix));
        }
    }
    return rtrim($path, '/') ?: '/';
}

function turnstilebored_render_assets(): void
{
    $path = turnstilebored_request_path();
    $needed = ($path === '/login' && turnstilebored_protects('login'))
        || ($path === '/register' && turnstilebored_protects('register'));
    if (!$needed) {
        return;
    }
    $nonce = function_exists('csp_nonce') ? csp_nonce() : '';
    echo '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer nonce="'
        . turnstilebored_e($nonce) . '"></script>' . "\n";
}

function turnstilebored_render_widget(string $form): void
{
    if (!turnstilebored_protects($form)) {
        return;
    }
    $s = turnstilebored_settings();
    $siteKey = trim((string)$s['site_key']);
    echo '<div class="mb-3"><div class="cf-turnstile" data-sitekey="' . turnstilebored_e($siteKey) . '" data-theme="auto"></div></div>';
}

function turnstilebored_http_post(string $url, string $body, int $timeout = 8): ?string
{
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        if ($ch === false) {
            return null;
        }
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $body,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_HTTPHEADER => ['Content-Type: application/x-www-form-urlencoded'],
        ]);
        $result = curl_exec($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        if (!is_string($result) || $status < 200 || $status >= 300) {
            return null;
        }
        return $result;
    }

    $context = stream_context_create([
        'http' => [
            'method' => 'POST',
            'header' => "Content-Type: application/x-www-form-urlencoded\r\n",
            'content' => $body,
            'timeout' => $timeout,
        ],
    ]);
    $result = @file_get_contents($url, false, $context);
    return is_string($result) ? $result : null;
}

function turnstilebored_verify(string $form): ?string
{
    if (!turnstilebored_protects($form)) {
        return null;
    }

    $token = trim((string)($_POST['cf-turnstile-response'] ?? ''));
    if ($token === '') {
        return turnstilebored_t('verify_missing', 'Please complete the Turnstile verification.');
    }

    $s = turnstilebored_settings();
    $remoteIp = function_exists('rate_limit_client_ip')
        ? rate_limit_client_ip()
        : (string)($_SERVER['REMOTE_ADDR'] ?? '');
    $body = http_build_query([
        'secret' => trim((string)$s['secret_key']),
        'response' => $token,
        'remoteip' => $remoteIp,
    ]);

    $raw = turnstilebored_http_post('https://challenges.cloudflare.com/turnstile/v0/siteverify', $body);
    if ($raw === null) {
        error_log('turnstilebored: siteverify request failed (network error); allowing request');
        return null;
    }
    $data = json_decode($raw, true);
    if (!is_array($data)) {
        error_log('turnstilebored: siteverify returned invalid JSON; allowing request');
        return null;
    }
    if (!empty($data['success'])) {
        return null;
    }

    $errorCodes = array_map('strval', (array)($data['error-codes'] ?? []));
    if (array_intersect($errorCodes, ['missing-input-secret', 'invalid-input-secret'])) {
        error_log('turnstilebored: Cloudflare rejected the configured secret key; allowing request');
        return null;
    }

    return turnstilebored_t('verify_failed', 'Turnstile verification failed. Please try again.');
}

function turnstilebored_trim(string $value, int $maxLength): string
{
    $value = trim($value);
    if (function_exists('mb_substr')) {
        return mb_substr($value, 0, $maxLength, 'UTF-8');
    }
    return substr($value, 0, $maxLength);
}

function turnstilebored_admin(): array
{
    global $pluginManager;
    if (!function_exists('is_logged_in') || !is_logged_in() || !function_exists('is_admin') || !is_admin()) {
        return ['status' => 403, 'body' => 'Forbidden', 'headers' => ['Content-Type' => 'text/plain; charset=utf-8']];
    }

    $error = '';
    $success = '';
    if (strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET')) === 'POST') {
        if (!function_exists('csrf_validate_request') || !csrf_validate_request()) {
            $error = turnstilebored_t('error_csrf', 'Invalid CSRF token. Reload the page and try again.');
        } else {
            $fields = [
                'active' => isset($_POST['active']) && $_POST['active'] === '1',
                'protect_login' => isset($_POST['protect_login']) && $_POST['protect_login'] === '1',
                'protect_register' => isset($_POST['protect_register']) && $_POST['protect_register'] === '1',
                'site_key' => turnstilebored_trim((string)($_POST['site_key'] ?? ''), 200),
                'secret_key' => turnstilebored_trim((string)($_POST['secret_key'] ?? ''), 200),
            ];
            foreach ($fields as $key => $value) {
                $pluginManager->setSetting('turnstilebored', $key, $value);
            }
            $success = turnstilebored_t('saved', 'Settings saved.');
        }
    }

    $s = turnstilebored_settings();
    $esc = 'turnstilebored_e';
    $base = rtrim((string)base_url(), '/');
    $token = function_exists('generate_csrf_token') ? generate_csrf_token() : '';
    $configured = turnstilebored_configured();
    ob_start();
    require_once dirname(__DIR__, 2) . '/views/admin_header.php';
    render_admin_header('turnstilebored');
    ?>
    <div class="page-head">
        <div>
            <h1 class="page-title">turnstilebored</h1>
            <p class="page-subtitle"><?= $esc(turnstilebored_t('page_subtitle', 'Protect login and registration with Cloudflare Turnstile.')) ?></p>
        </div>
        <div class="page-actions">
            <a class="btn btn-outline-secondary" href="<?= $esc($base . '/') ?>"><i class="fas fa-house me-1"></i> <?= $esc(t('home')) ?></a>
        </div>
    </div>

    <?php if ($error !== ''): ?><div class="alert alert-danger" role="alert"><?= $esc($error) ?></div><?php endif; ?>
    <?php if ($success !== ''): ?><div class="alert alert-success" role="status"><?= $esc($success) ?></div><?php endif; ?>
    <?php if (!$configured): ?>
        <div class="alert alert-warning" role="status"><?= $esc(turnstilebored_t('not_configured_warning', 'Keys are missing: Turnstile is not active yet.')) ?></div>
    <?php endif; ?>

    <div class="card shadow-sm">
        <div class="card-header">
            <h5 class="card-title mb-0"><i class="fas fa-shield-halved me-2"></i>Cloudflare Turnstile</h5>
        </div>
        <div class="card-body">
            <form method="post" action="<?= $esc($base . '/admin/turnstilebored') ?>">
                <input type="hidden" name="csrf_token" value="<?= $esc($token) ?>">
                <div class="form-check form-switch mb-2">
                    <input class="form-check-input" type="checkbox" id="active" name="active" value="1" <?= !empty($s['active']) ? 'checked' : '' ?>>
                    <label class="form-check-label" for="active"><?= $esc(turnstilebored_t('active', 'Enable Turnstile protection')) ?></label>
                </div>
                <div class="form-check form-switch mb-2">
                    <input class="form-check-input" type="checkbox" id="protect_login" name="protect_login" value="1" <?= !empty($s['protect_login']) ? 'checked' : '' ?>>
                    <label class="form-check-label" for="protect_login"><?= $esc(turnstilebored_t('protect_login', 'Protect login form')) ?></label>
                </div>
                <div class="form-check form-switch mb-3">
                    <input class="form-check-input" type="checkbox" id="protect_register" name="protect_register" value="1" <?= !empty($s['protect_register']) ? 'checked' : '' ?>>
                    <label class="form-check-label" for="protect_register"><?= $esc(turnstilebored_t('protect_register', 'Protect registration form')) ?></label>
                </div>
                <div class="mb-3">
                    <label class="form-label" for="site_key"><?= $esc(turnstilebored_t('site_key', 'Turnstile Site Key')) ?></label>
                    <input class="form-control" id="site_key" name="site_key" maxlength="200" autocomplete="off" value="<?= $esc((string)$s['site_key']) ?>">
                </div>
                <div class="mb-3">
                    <label class="form-label" for="secret_key"><?= $esc(turnstilebored_t('secret_key', 'Turnstile Secret Key')) ?></label>
                    <input class="form-control" id="secret_key" name="secret_key" type="password" maxlength="200" autocomplete="new-password" value="<?= $esc((string)$s['secret_key']) ?>">
                    <div class="form-text"><?= $esc(turnstilebored_t('keys_hint', 'Create a free Turnstile widget in the Cloudflare dashboard and paste the Site Key and Secret Key here. Protection activates only when both keys are set.')) ?></div>
                </div>
                <button class="btn btn-primary" type="submit"><i class="fas fa-save me-1"></i> <?= $esc(t('save_changes')) ?></button>
            </form>
        </div>
    </div>
    <?php
    require dirname(__DIR__, 2) . '/views/admin_footer.php';
    $html = (string)ob_get_clean();
    return ['status' => 200, 'body' => $html, 'headers' => [
        'Content-Type' => 'text/html; charset=utf-8',
        'Cache-Control' => 'no-store, private',
    ]];
}

function turnstilebored_admin_sidebar(): void
{
    if (!is_logged_in() || !is_admin()) {
        return;
    }
    $active = turnstilebored_request_path() === '/admin/turnstilebored';
    $url = turnstilebored_e(rtrim((string)base_url(), '/') . '/admin/turnstilebored');
    $label = turnstilebored_t('sidebar_label', 'Turnstile');
    echo '<li><a href="' . $url . '" class="' . ($active ? 'active' : '') . '"'
        . ($active ? ' aria-current="page"' : '') . '>'
        . '<i class="fas fa-shield-halved"></i><span>' . turnstilebored_e($label) . '</span></a></li>';
}

function turnstilebored_init(): void
{
    global $pluginManager;
    if (!isset($pluginManager)) {
        return;
    }

    $pluginManager->addHook('frontend_before_render', 'turnstilebored_render_assets');
    $pluginManager->addHook('login_form_before_submit', function (): void {
        turnstilebored_render_widget('login');
    });
    $pluginManager->addHook('register_form_before_submit', function (): void {
        turnstilebored_render_widget('register');
    });
    $pluginManager->addHook('auth_pre_login', function ($username = '', $password = ''): ?string {
        return turnstilebored_verify('login');
    });
    $pluginManager->addHook('auth_pre_register', function ($username = '', $email = ''): ?string {
        return turnstilebored_verify('register');
    });
    $pluginManager->addHook('admin_sidebar_items', 'turnstilebored_admin_sidebar');
    $pluginManager->registerRoute('GET', '/admin/turnstilebored', 'turnstilebored_admin');
    $pluginManager->registerRoute('POST', '/admin/turnstilebored', 'turnstilebored_admin');
}
