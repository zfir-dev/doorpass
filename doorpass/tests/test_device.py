import hashlib
from datetime import timedelta

from odoo import fields
from odoo.exceptions import UserError
from odoo.tests import tagged
from odoo.tests.common import TransactionCase

from .common import DoorPassTestMixin


@tagged('post_install', '-at_install', 'doorpass')
class TestDoorPassDevice(DoorPassTestMixin, TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._doorpass_setup()

    def test_pairing_code(self):
        device = self.Device.with_user(self.manager).create({'name': 'East Gate'})
        self.assertEqual(device.state, 'pending')
        device.action_generate_pairing_code()
        self.assertEqual(len(device.pairing_code), 8)
        self.assertRegex(device.pairing_code, r'^[A-HJ-NP-Z2-9]{8}$')
        self.assertGreater(device.pairing_expires_at, fields.Datetime.now())
        self.assertIn('/doorpass/scanner#pair=%s' % device.pairing_code, device.pairing_payload)
        self.assertTrue(device.pairing_qr)

    def test_pair_and_authenticate(self):
        device = self.Device.create({'name': 'West Gate'})
        device.action_generate_pairing_code()
        code = device.pairing_code
        paired, raw = self.Device._doorpass_pair(code.lower()[:4] + '-' + code.lower()[4:], operator_name='Rin')
        self.assertEqual(paired, device)
        self.assertTrue(raw.startswith('dpd_'))
        self.assertEqual(device.state, 'active')
        self.assertFalse(device.pairing_code)
        self.assertEqual(device.operator_name, 'Rin')
        stored = device.sudo().token_hash
        self.assertNotEqual(stored, raw)
        self.assertNotIn(raw, stored)
        self.assertEqual(stored, hashlib.sha256(raw.encode()).hexdigest())
        self.assertEqual(self.Device._doorpass_authenticate(raw), device)
        self.assertFalse(self.Device._doorpass_authenticate(raw + 'x'))
        self.assertFalse(self.Device._doorpass_authenticate('Bearer junk'))
        # A code works once.
        self.assertEqual(self.Device._doorpass_pair(code), (None, None))

    def test_expired_code_is_rejected(self):
        device = self.Device.create({'name': 'South Gate'})
        device.action_generate_pairing_code()
        device.pairing_expires_at = fields.Datetime.now() - timedelta(minutes=1)
        self.assertEqual(self.Device._doorpass_pair(device.pairing_code), (None, None))
        self.assertEqual(device.state, 'pending')

    def test_revocation(self):
        device, raw = self._doorpass_paired_device()
        self.assertTrue(self.Device._doorpass_authenticate(raw))
        device.action_revoke()
        self.assertEqual(device.state, 'revoked')
        self.assertFalse(self.Device._doorpass_authenticate(raw))
        with self.assertRaises(UserError):
            device.action_generate_pairing_code()

    def test_repair_replaces_token(self):
        device, raw = self._doorpass_paired_device()
        device.action_generate_pairing_code()
        same, raw2 = self.Device._doorpass_pair(device.pairing_code)
        self.assertEqual(same, device)
        self.assertFalse(self.Device._doorpass_authenticate(raw))
        self.assertEqual(self.Device._doorpass_authenticate(raw2), device)

    def test_single_active_device(self):
        first, _raw = self._doorpass_paired_device('Main Gate')
        second = self.Device.create({'name': 'Side Gate'})
        with self.assertRaises(UserError):
            second.action_generate_pairing_code()
        # A code generated before the first device was paired is refused at pairing time too.
        first.action_revoke()
        second.action_generate_pairing_code()
        third, _raw3 = self._doorpass_paired_device('Back Gate')
        with self.assertRaises(UserError):
            self.Device._doorpass_pair(second.pairing_code)
        third.action_revoke()
        paired, raw = self.Device._doorpass_pair(second.pairing_code)
        self.assertEqual(paired, second)

    def test_device_sees_enabled_events(self):
        device, _raw = self._doorpass_paired_device('Roaming Gate')
        self.assertIn(self.event, device._doorpass_events())
        self.assertTrue(device._doorpass_allows(self.event))
        self.event.doorpass_enabled = False
        self.assertFalse(device._doorpass_allows(self.event))
        self.assertNotIn(self.event, device._doorpass_events())

    def test_access_rights(self):
        device = self.Device.create({'name': 'Read Only Gate'})
        self.assertEqual(device.with_user(self.officer).name, 'Read Only Gate')
        with self.assertRaises(Exception):
            self.Device.with_user(self.officer).create({'name': 'Officer Gate'})
        self.Device.with_user(self.manager).create({'name': 'Manager Gate'})
