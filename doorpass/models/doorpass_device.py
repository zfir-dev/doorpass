import base64
import hashlib
import re
import secrets
from datetime import timedelta

from odoo import _, api, fields, models
from odoo.exceptions import UserError

PAIRING_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
PAIRING_CODE_LENGTH = 8
PAIRING_TTL_MINUTES = 15
TOKEN_PREFIX = 'dpd_'


def hash_token(raw):
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def normalize_code(code):
    return re.sub(r'[^A-Z0-9]', '', str(code or '').upper())


class DoorpassDevice(models.Model):
    _name = 'doorpass.device'
    _description = 'DoorPass Paired Device'
    _inherit = ['mail.thread', 'doorpass.edition.mixin']
    _order = 'state, name, id desc'

    name = fields.Char('Device Name', required=True, tracking=True, default=lambda self: _('Gate scanner'))
    active = fields.Boolean(default=True)
    state = fields.Selection([
        ('pending', 'Awaiting Pairing'),
        ('active', 'Paired'),
        ('revoked', 'Revoked'),
    ], default='pending', required=True, readonly=True, tracking=True, copy=False)
    user_id = fields.Many2one('res.users', 'Responsible', default=lambda self: self.env.user)
    operator_name = fields.Char('Operator', help='Name entered on the device when it was paired.')
    user_agent = fields.Char('Device Browser', readonly=True, copy=False)
    pairing_code = fields.Char('Pairing Code', readonly=True, copy=False, index=True)
    pairing_expires_at = fields.Datetime('Pairing Code Expires', readonly=True, copy=False)
    pairing_payload = fields.Char('Pairing Link', compute='_compute_pairing')
    pairing_qr = fields.Binary('Pairing QR', compute='_compute_pairing', attachment=False)
    token_hash = fields.Char('Token Hash', readonly=True, copy=False, index=True, groups='base.group_system')
    token_hint = fields.Char('Token', readonly=True, copy=False, help='Last characters of the device token.')
    paired_at = fields.Datetime(readonly=True, copy=False)
    last_sync_at = fields.Datetime('Last Sync', readonly=True, copy=False)
    scan_count = fields.Integer('Scans', readonly=True, copy=False)
    checkin_ids = fields.One2many('doorpass.scan.log', 'device_id', string='Check-In Log')

    _token_hash_unique = models.Constraint(
        'UNIQUE(token_hash)',
        'Device tokens must be unique.',
    )
    _pairing_code_unique = models.Constraint(
        'UNIQUE(pairing_code)',
        'Pairing codes must be unique.',
    )

    @api.depends('pairing_code', 'pairing_expires_at')
    def _compute_pairing(self):
        now = fields.Datetime.now()
        for device in self:
            live = device.pairing_code and device.pairing_expires_at and device.pairing_expires_at > now
            if not live:
                device.pairing_payload = False
                device.pairing_qr = False
                continue
            payload = '%s/doorpass/scanner#pair=%s' % (device.get_base_url(), device.pairing_code)
            device.pairing_payload = payload
            try:
                png = self.env['ir.actions.report'].barcode('QR', payload, width=280, height=280)
                device.pairing_qr = base64.b64encode(png)
            except Exception:  # noqa: BLE001 - a missing QR renderer must not break the form
                device.pairing_qr = False

    # ------------------------------------------------------------------
    # Device limit
    # ------------------------------------------------------------------

    @api.model
    def _doorpass_device_limit(self):
        """How many devices may be paired at once (0 = unlimited)."""
        return 1

    def _doorpass_check_limit(self):
        limit = self._doorpass_device_limit()
        if not limit:
            return
        for device in self:
            others = self.sudo().search_count([('state', '=', 'active'), ('id', '!=', device.id)])
            if others >= limit:
                raise UserError(self._doorpass_limit_message(limit))

    @api.model
    def _doorpass_limit_message(self, limit):
        if self._doorpass_is_pro():
            return _(
                'DoorPass supports %(limit)s active scanner device until your DoorPass Pro licence is active. '
                'Revoke the paired device before pairing another one, or activate your licence in '
                'Settings > Events > DoorPass Pro.', limit=limit)
        return _(
            'DoorPass Lite supports %(limit)s active scanner device. Revoke the paired device before pairing '
            'another one, or upgrade to DoorPass Pro (%(url)s) for unlimited scanner devices and multi-gate sync.',
            limit=limit, url=self._doorpass_upgrade_url())

    # ------------------------------------------------------------------
    # Pairing
    # ------------------------------------------------------------------

    def action_generate_pairing_code(self):
        for device in self:
            if device.state == 'revoked':
                raise UserError(_('Revoked devices cannot be paired again. Create a new device instead.'))
            device._doorpass_check_limit()
            device.write({
                'pairing_code': self._doorpass_new_code(),
                'pairing_expires_at': fields.Datetime.now() + timedelta(minutes=PAIRING_TTL_MINUTES),
            })
        return True

    def _doorpass_new_code(self):
        for _attempt in range(10):
            code = ''.join(secrets.choice(PAIRING_ALPHABET) for _i in range(PAIRING_CODE_LENGTH))
            if not self.sudo().with_context(active_test=False).search_count([('pairing_code', '=', code)]):
                return code
        raise UserError(_('Could not generate a unique pairing code, please try again.'))

    def action_revoke(self):
        self.sudo().write({
            'state': 'revoked',
            'token_hash': False,
            'token_hint': False,
            'pairing_code': False,
            'pairing_expires_at': False,
        })
        return True

    @api.model
    def _doorpass_pair(self, code, operator_name=None, user_agent=None):
        """Exchange a live pairing code for a new bearer token.

        Returns (device, raw_token), or (None, None) for an unknown or expired code.
        Raises UserError when the device limit is reached.
        """
        code = normalize_code(code)
        if len(code) < 6:
            return None, None
        device = self.sudo().search([
            ('pairing_code', '=', code),
            ('pairing_expires_at', '>', fields.Datetime.now()),
            ('state', '!=', 'revoked'),
        ], limit=1)
        if not device:
            return None, None
        device._doorpass_check_limit()
        raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
        vals = {
            'state': 'active',
            'token_hash': hash_token(raw),
            'token_hint': raw[-4:],
            'pairing_code': False,
            'pairing_expires_at': False,
            'paired_at': fields.Datetime.now(),
            'user_agent': (user_agent or '')[:255] or False,
        }
        if operator_name:
            vals['operator_name'] = str(operator_name)[:64]
        device.write(vals)
        return device, raw

    @api.model
    def _doorpass_authenticate(self, raw):
        raw = str(raw or '').strip()
        if not raw.startswith(TOKEN_PREFIX) or len(raw) < 20:
            return self.browse()
        return self.sudo().search([('token_hash', '=', hash_token(raw)), ('state', '=', 'active')], limit=1)

    def _doorpass_events(self):
        self.ensure_one()
        return self.env['event.event'].sudo().search([('doorpass_enabled', '=', True)], order='date_begin, id')

    def _doorpass_allows(self, event):
        self.ensure_one()
        return bool(event) and event.doorpass_enabled

    def _doorpass_public(self):
        self.ensure_one()
        return {'id': self.id, 'name': self.name, 'operator': self.operator_name or ''}
