import secrets

from odoo import _, api, fields, models
from odoo.exceptions import UserError

from . import signer


class EventRegistration(models.Model):
    _inherit = 'event.registration'

    doorpass_token = fields.Char('DoorPass Token', default=lambda self: secrets.token_urlsafe(18),
        copy=False, index=True, readonly=True)
    doorpass_qr_payload = fields.Char('QR Payload', compute='_compute_doorpass_qr_payload',
        help='Signed, tamper-proof payload encoded in the attendee QR code.')
    doorpass_pass_url = fields.Char('Attendee Pass', compute='_compute_doorpass_pass_url')
    doorpass_scan_count = fields.Integer('Entries', readonly=True, copy=False)
    doorpass_last_scan_at = fields.Datetime('Last Scan', readonly=True, copy=False)
    doorpass_last_direction = fields.Selection([('in', 'In'), ('out', 'Out')], string='Last Direction',
        readonly=True, copy=False)
    doorpass_checkin_ids = fields.One2many('doorpass.scan.log', 'registration_id', string='Scans')

    _doorpass_token_unique = models.Constraint(
        'UNIQUE(doorpass_token)',
        'Each registration needs its own DoorPass token.',
    )

    @api.depends('doorpass_token', 'event_id', 'event_ticket_id', 'name')
    def _compute_doorpass_qr_payload(self):
        for registration in self:
            registration.doorpass_qr_payload = registration._doorpass_sign() or False

    @api.depends('doorpass_token')
    def _compute_doorpass_pass_url(self):
        for registration in self:
            registration.doorpass_pass_url = (
                '/doorpass/ticket/%s' % registration.doorpass_token if registration.doorpass_token else False)

    def _doorpass_claims(self):
        self.ensure_one()
        return {
            'v': 1,
            'e': self.event_id.id,
            't': self.doorpass_token,
            'n': (self.name or '')[:48],
            'r': (self.event_ticket_id.name or '')[:32],
        }

    def _doorpass_sign(self):
        self.ensure_one()
        if not self.doorpass_token or not self.event_id or not self.event_id._origin.id:
            return None
        return signer.sign(self._doorpass_claims(), self.event_id._doorpass_secret())

    def _doorpass_snapshot_row(self):
        self.ensure_one()
        return {
            'token': self.doorpass_token,
            'barcode': self.barcode or '',
            'name': self.name or self.partner_id.name or '',
            'email': self.email or '',
            'tier_id': self.event_ticket_id.id or False,
            'tier': self.event_ticket_id.name or '',
            'state': self.state,
            'scan_count': self.doorpass_scan_count,
            'last_direction': self.doorpass_last_direction or False,
            'last_scan_at': self.doorpass_last_scan_at and fields.Datetime.to_string(self.doorpass_last_scan_at),
        }

    def action_doorpass_open_pass(self):
        self.ensure_one()
        return {'type': 'ir.actions.act_url', 'url': self.doorpass_pass_url, 'target': 'new'}

    def action_doorpass_manual_checkin(self):
        """Check attendees in from the back office, through the same policy as a scan."""
        Log = self.env['doorpass.scan.log']
        for registration in self:
            log, _replayed, _conflict = Log._doorpass_process(
                registration.event_id, registration.doorpass_token, direction='in', offline=False,
                note=_('Manual check-in by %s') % self.env.user.name)
            if log.result != 'accepted':
                raise UserError(_('%(name)s could not be checked in: %(reason)s',
                                  name=registration.name or registration.doorpass_token, reason=log.note or log.result))
        return True

    def action_doorpass_undo_checkin(self):
        """Reverse a mistaken check-in: the ticket can be scanned again."""
        for registration in self:
            if not registration.doorpass_scan_count:
                raise UserError(_('%s is not checked in.') % (registration.name or registration.doorpass_token))
            accepted = registration.doorpass_checkin_ids.sudo().filtered(lambda log: log.result == 'accepted')
            accepted.write({'result': 'undone', 'note': _('Undone by %s') % self.env.user.name})
            registration.sudo().write({
                'doorpass_scan_count': 0,
                'doorpass_last_scan_at': False,
                'doorpass_last_direction': False,
                'state': 'open' if registration.state == 'done' else registration.state,
            })
        return True

    def action_doorpass_checkins(self):
        self.ensure_one()
        return {
            'type': 'ir.actions.act_window',
            'name': _('Scans'),
            'res_model': 'doorpass.scan.log',
            'view_mode': 'list,form',
            'domain': [('registration_id', '=', self.id)],
            'context': {'create': False},
        }
