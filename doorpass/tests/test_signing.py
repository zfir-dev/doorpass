from odoo.exceptions import AccessError
from odoo.tests import tagged
from odoo.tests.common import TransactionCase

from ..models import signer
from .common import DoorPassTestMixin


@tagged('post_install', '-at_install', 'doorpass')
class TestDoorPassSigning(DoorPassTestMixin, TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._doorpass_setup()

    def test_tokens_are_unique_and_long(self):
        tokens = (self.reg_ada | self.reg_bo | self.reg_cy | self.reg_other).mapped('doorpass_token')
        self.assertEqual(len(set(tokens)), 4)
        self.assertTrue(all(len(token) >= 20 for token in tokens))
        self.assertEqual(self.reg_ada.doorpass_pass_url, '/doorpass/ticket/%s' % self.reg_ada.doorpass_token)

    def test_each_event_has_its_own_secret(self):
        secrets_ = {self.event._doorpass_secret(), self.other_event._doorpass_secret()}
        self.assertEqual(len(secrets_), 2)
        self.assertGreaterEqual(len(self.event._doorpass_secret()), 40)
        copy = self.event.copy()
        self.assertNotEqual(copy._doorpass_secret(), self.event._doorpass_secret())

    def test_payload_round_trip(self):
        payload = self.reg_ada.doorpass_qr_payload
        self.assertTrue(payload.startswith('DP1.'))
        claims = signer.verify(payload, self.event._doorpass_secret())
        self.assertEqual(claims['e'], self.event.id)
        self.assertEqual(claims['t'], self.reg_ada.doorpass_token)
        self.assertEqual(claims['n'], 'Ada Quill')
        self.assertEqual(claims['r'], 'Standard')

    def test_tampered_payloads_are_rejected(self):
        secret = self.event._doorpass_secret()
        payload = self.reg_ada.doorpass_qr_payload
        prefix, body, sig = payload.split('.')
        claims = signer.verify(payload, secret)
        claims['r'] = 'VIP Weekend'
        forged_body = signer.b64u_encode(__import__('json').dumps(claims).encode())
        self.assertIsNone(signer.verify('.'.join([prefix, forged_body, sig]), secret))
        flipped = sig[:-2] + ('A' if sig[-2] != 'A' else 'B') + sig[-1]
        self.assertIsNone(signer.verify('.'.join([prefix, body, flipped]), secret))
        self.assertIsNone(signer.verify(payload, self.other_event._doorpass_secret()))
        self.assertIsNone(signer.verify('DP1.garbage', secret))
        self.assertIsNone(signer.verify('not-a-ticket', secret))
        self.assertIsNone(signer.verify(payload, ''))

    def test_forged_payload_is_logged_invalid(self):
        payload = self.reg_ada.doorpass_qr_payload
        prefix, body, sig = payload.split('.')
        log, _replayed, _conflict = self.Log._doorpass_process(self.event, '.'.join([prefix, body, sig[::-1]]))
        self.assertEqual(log.result, 'invalid')
        self.assertEqual(log.note, 'Invalid signature')
        self.assertEqual(self.reg_ada.state, 'open')

    def test_regenerating_secret_invalidates_codes(self):
        old_payload = self.reg_ada.doorpass_qr_payload
        self.event.with_user(self.manager).action_doorpass_regenerate_secret()
        self.assertIsNone(signer.verify(old_payload, self.event._doorpass_secret()))
        self.reg_ada.invalidate_recordset(['doorpass_qr_payload'])
        self.assertNotEqual(self.reg_ada.doorpass_qr_payload, old_payload)
        self.assertTrue(signer.verify(self.reg_ada.doorpass_qr_payload, self.event._doorpass_secret()))

    def test_secret_restricted_to_managers(self):
        self.event.with_user(self.manager).read(['doorpass_signing_secret'])
        with self.assertRaises(AccessError):
            self.event.with_user(self.officer).read(['doorpass_signing_secret'])
        # Officers can still see signed payloads (computed with sudo).
        self.assertTrue(self.reg_ada.with_user(self.officer).doorpass_qr_payload.startswith('DP1.'))
