import secrets

from odoo import _, fields, models
from odoo.exceptions import AccessError


def _new_secret():
    return secrets.token_urlsafe(32)


class EventEvent(models.Model):
    _name = 'event.event'
    _inherit = ['event.event', 'doorpass.edition.mixin']

    doorpass_enabled = fields.Boolean('DoorPass Check-In', default=True,
        help='Allow the paired DoorPass scanner to check attendees in for this event.')
    doorpass_signing_secret = fields.Char('Signing Secret', default=lambda self: _new_secret(), copy=False,
        groups='event.group_event_manager',
        help='Secret used to sign attendee QR codes. Regenerating it invalidates every QR code already sent.')
    doorpass_checkin_policy = fields.Selection([('single', 'Single entry')], string='Check-In Policy',
        default='single', required=True, help='Single entry: each ticket is accepted once.')
    doorpass_allow_offline_sync = fields.Boolean('Allow Offline Scanning', default=True,
        help='Scanners download signed tickets and validate them without a connection, then sync. '
             'When disabled, every scan is checked online.')
    doorpass_device_count = fields.Integer('Paired Devices', compute='_compute_doorpass_stats')
    doorpass_checkin_count = fields.Integer('Scans', compute='_compute_doorpass_stats')
    doorpass_checked_in_count = fields.Integer('Checked In', compute='_compute_doorpass_stats')

    def _compute_doorpass_stats(self):
        Device = self.env['doorpass.device']
        Log = self.env['doorpass.scan.log']
        Registration = self.env['event.registration']
        for event in self:
            event_id = event._origin.id
            if not event_id:
                event.doorpass_device_count = event.doorpass_checkin_count = event.doorpass_checked_in_count = 0
                continue
            event.doorpass_device_count = Device.search_count(event._doorpass_device_domain())
            event.doorpass_checkin_count = Log.search_count([('event_id', '=', event_id)])
            event.doorpass_checked_in_count = Registration.search_count(
                [('event_id', '=', event_id), ('doorpass_scan_count', '>', 0)])

    def _doorpass_device_domain(self):
        return [('state', '!=', 'revoked')]

    def _doorpass_secret(self):
        """The signing secret, created on demand (sudo: the field is restricted to managers)."""
        self.ensure_one()
        event = self.sudo()
        if not event.doorpass_signing_secret:
            event.doorpass_signing_secret = _new_secret()
        return event.doorpass_signing_secret

    def _doorpass_policy_for(self, ticket=None):
        """Effective (policy, max entries) for a ticket tier; max 0 means unlimited."""
        self.ensure_one()
        return 'single', 1

    def _doorpass_api_payload(self):
        self.ensure_one()
        return {
            'id': self.id,
            'name': self.name,
            'date_begin': fields.Datetime.to_string(self.date_begin),
            'date_end': fields.Datetime.to_string(self.date_end),
            'date_tz': self.date_tz or 'UTC',
            'policy': self.doorpass_checkin_policy,
            'max_scans': 1,
            'allow_offline': self.doorpass_allow_offline_sync,
        }

    def _doorpass_snapshot_tiers(self):
        self.ensure_one()
        return [{'id': ticket.id, 'name': ticket.name, 'policy': 'inherit', 'max_scans': 1}
                for ticket in self.sudo().event_ticket_ids]

    def action_doorpass_regenerate_secret(self):
        if not self.env.user.has_group('event.group_event_manager'):
            raise AccessError(_('Only event managers can regenerate the signing secret.'))
        for event in self:
            event.sudo().doorpass_signing_secret = _new_secret()
        return True

    def action_doorpass_open_scanner(self):
        self.ensure_one()
        return {'type': 'ir.actions.act_url', 'url': '/doorpass/scanner?event_id=%s' % self.id, 'target': 'new'}

    def action_doorpass_devices(self):
        self.ensure_one()
        return {
            'type': 'ir.actions.act_window',
            'name': _('Paired Devices'),
            'res_model': 'doorpass.device',
            'view_mode': 'list,form',
            'domain': self._doorpass_device_domain(),
        }

    def action_doorpass_checkins(self):
        self.ensure_one()
        return {
            'type': 'ir.actions.act_window',
            'name': _('Check-In Log'),
            'res_model': 'doorpass.scan.log',
            'view_mode': 'list,form',
            'domain': [('event_id', '=', self.id)],
            'context': {'create': False},
        }

    def action_doorpass_checked_in(self):
        self.ensure_one()
        return {
            'type': 'ir.actions.act_window',
            'name': _('Checked-In Attendees'),
            'res_model': 'event.registration',
            'view_mode': 'list,form',
            'domain': [('event_id', '=', self.id), ('doorpass_scan_count', '>', 0)],
            'context': {'create': False},
        }
