from odoo.exceptions import UserError
from odoo.tests import tagged
from odoo.tests.common import TransactionCase

from .common import DoorPassTestMixin


@tagged('post_install', '-at_install', 'doorpass')
class TestDoorPassCheckinPolicy(DoorPassTestMixin, TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._doorpass_setup()

    def scan(self, registration, direction='in', code=None, event=None):
        log, _replayed, _conflict = self.Log._doorpass_process(
            event or self.event, code or registration.doorpass_qr_payload, direction=direction)
        return log

    def test_single_entry(self):
        first = self.scan(self.reg_ada)
        self.assertEqual(first.result, 'accepted')
        self.assertEqual(self.reg_ada.state, 'done')
        self.assertEqual(self.reg_ada.doorpass_scan_count, 1)
        self.assertEqual(self.reg_ada.doorpass_last_direction, 'in')
        self.assertTrue(self.reg_ada.doorpass_last_scan_at)
        second = self.scan(self.reg_ada)
        self.assertEqual(second.result, 'duplicate')
        self.assertIn('Already checked in', second.note)
        self.assertEqual(self.reg_ada.doorpass_scan_count, 1)
        # Single entry ignores exit scans: they count as another entry attempt.
        self.assertEqual(self.scan(self.reg_ada, 'out').result, 'duplicate')
        self.assertEqual(self.event._doorpass_policy_for(self.tier_vip), ('single', 1))

    def test_cancelled_and_unconfirmed(self):
        self.reg_cy.action_cancel()
        self.assertEqual(self.scan(self.reg_cy).result, 'revoked')
        self.reg_ada.state = 'draft'
        log = self.scan(self.reg_ada)
        self.assertEqual(log.result, 'invalid')
        self.assertEqual(log.note, 'Registration not confirmed')

    def test_wrong_event_unknown_and_raw_codes(self):
        # Signed with another event's secret: rejected before any lookup.
        log = self.scan(self.reg_other, event=self.event)
        self.assertEqual(log.result, 'invalid')
        self.assertEqual(log.note, 'Invalid signature')
        raw_other = self.scan(self.reg_other, code=self.reg_other.doorpass_token, event=self.event)
        self.assertEqual(raw_other.note, 'Ticket is for another event')
        self.assertEqual(self.scan(self.reg_ada, code='nope-nope-nope').note, 'Unknown ticket')
        # Manual token entry and Odoo badge barcodes both work.
        self.assertEqual(self.scan(self.reg_ada, code=self.reg_ada.doorpass_token).result, 'accepted')
        self.assertEqual(self.scan(self.reg_cy, code=self.reg_cy.barcode).result, 'accepted')

    def test_manual_checkin_and_undo(self):
        self.reg_bo.with_user(self.officer).action_doorpass_manual_checkin()
        self.assertEqual(self.reg_bo.state, 'done')
        self.assertEqual(self.reg_bo.doorpass_scan_count, 1)
        log = self.reg_bo.doorpass_checkin_ids
        self.assertEqual(log.result, 'accepted')
        self.assertIn('Manual check-in by Gate Officer', log.note)
        self.assertFalse(log.device_id)
        with self.assertRaises(UserError):
            self.reg_bo.action_doorpass_manual_checkin()
        self.reg_bo.with_user(self.officer).action_doorpass_undo_checkin()
        self.assertEqual(self.reg_bo.state, 'open')
        self.assertEqual(self.reg_bo.doorpass_scan_count, 0)
        self.assertFalse(self.reg_bo.doorpass_last_scan_at)
        self.assertEqual(log.result, 'undone')
        with self.assertRaises(UserError):
            self.reg_bo.action_doorpass_undo_checkin()
        # The ticket scans again after an undo.
        self.assertEqual(self.scan(self.reg_bo).result, 'accepted')

    def test_event_stats_and_buttons(self):
        self.scan(self.reg_ada)
        self.scan(self.reg_ada)
        self.event.invalidate_recordset()
        self.assertEqual(self.event.doorpass_checkin_count, 2)
        self.assertEqual(self.event.doorpass_checked_in_count, 1)
        action = self.event.action_doorpass_open_scanner()
        self.assertEqual(action['url'], '/doorpass/scanner?event_id=%s' % self.event.id)
        self.assertEqual(self.event.action_doorpass_checkins()['res_model'], 'doorpass.scan.log')
        self.assertEqual(self.reg_ada.action_doorpass_open_pass()['url'], self.reg_ada.doorpass_pass_url)
