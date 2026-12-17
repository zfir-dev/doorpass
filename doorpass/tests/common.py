from datetime import timedelta

from odoo import fields
from odoo.tests.common import new_test_user


class DoorPassTestMixin:
    """Made-up events, tiers and attendees shared by the DoorPass tests."""

    @classmethod
    def _doorpass_setup(cls):
        env = cls.env
        now = fields.Datetime.now()
        cls.manager = new_test_user(env, login='dp_manager', name='Gate Manager',
                                    groups='base.group_user,event.group_event_manager')
        cls.officer = new_test_user(env, login='dp_officer', name='Gate Officer',
                                    groups='base.group_user,event.group_event_user')
        cls.event = env['event.event'].create({
            'name': 'Lumen Harbour Festival',
            'date_begin': now + timedelta(days=1),
            'date_end': now + timedelta(days=2),
        })
        cls.tier_standard = env['event.event.ticket'].create({'name': 'Standard', 'event_id': cls.event.id})
        cls.tier_vip = env['event.event.ticket'].create({'name': 'VIP Weekend', 'event_id': cls.event.id})
        cls.other_event = env['event.event'].create({
            'name': 'Copperline Dev Summit',
            'date_begin': now + timedelta(days=3),
            'date_end': now + timedelta(days=4),
        })
        Registration = env['event.registration']
        cls.reg_ada = Registration.create({'event_id': cls.event.id, 'event_ticket_id': cls.tier_standard.id,
                                           'name': 'Ada Quill', 'email': 'ada.quill@example.com', 'state': 'open'})
        cls.reg_bo = Registration.create({'event_id': cls.event.id, 'event_ticket_id': cls.tier_vip.id,
                                          'name': 'Bo Lindqvist', 'email': 'bo.lindqvist@example.com', 'state': 'open'})
        cls.reg_cy = Registration.create({'event_id': cls.event.id, 'event_ticket_id': cls.tier_standard.id,
                                          'name': 'Cy Moreau', 'email': 'cy.moreau@example.com', 'state': 'open'})
        cls.reg_other = Registration.create({'event_id': cls.other_event.id, 'name': 'Dee Okafor',
                                             'email': 'dee.okafor@example.com', 'state': 'open'})
        cls.Log = env['doorpass.scan.log']
        cls.Device = env['doorpass.device']

    @classmethod
    def _doorpass_paired_device(cls, name='North Gate', **vals):
        device = cls.Device.create(dict(vals, name=name))
        device.action_generate_pairing_code()
        device, raw = cls.Device._doorpass_pair(device.pairing_code, operator_name='Gate Tester')
        return device, raw
