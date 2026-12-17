import secrets


def post_init_hook(env):
    """Give every existing event its own signing secret and every registration its own token.

    Column defaults are evaluated once when a column is created, so rows that existed before
    the module was installed would otherwise share one value.
    """
    for event in env['event.event'].with_context(active_test=False).search([]):
        event.sudo().doorpass_signing_secret = secrets.token_urlsafe(32)
    registrations = env['event.registration'].with_context(active_test=False).search([])
    for registration in registrations:
        registration.doorpass_token = secrets.token_urlsafe(18)
