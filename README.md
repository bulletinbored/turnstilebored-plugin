# turnstilebored

Bulletinbored plugin that protects login and registration forms with Cloudflare Turnstile.

## Setup

1. In the Cloudflare dashboard open **Turnstile**, create a widget for the forum domain and copy the **Site Key** and **Secret Key**.
2. In **Admin → Extensions → Turnstile** (`/admin/turnstilebored`) paste both keys, choose which forms to protect and save.
3. Protection starts only when the plugin is active and both keys are set. Test login and registration in a private window before relying on it.
4. If you get locked out after a misconfiguration, disable the plugin by setting `"turnstilebored": {"enabled": false}` in `data/plugins.json` via the hosting file manager.

The plugin requires the core hooks `login_form_before_submit`, `register_form_before_submit`, `auth_pre_login` and `auth_pre_register`, and adds `challenges.cloudflare.com` to the core Content-Security-Policy.

## Behaviour

- The Turnstile widget is rendered only on protected forms.
- Tokens are verified server-side against `https://challenges.cloudflare.com/turnstile/v0/siteverify`.
- If the Turnstile endpoint is unreachable or the keys are rejected as invalid by Cloudflare, the plugin logs the error and lets the request through to avoid locking everyone out of the forum.
- Missing or invalid user tokens block the request with a translated error message.

License: 0BSD.
